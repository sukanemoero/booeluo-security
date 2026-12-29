#!/usr/bin/env python3
"""Rootless Security lifecycle management, Quadlet installation, and OpenBao unseal."""
import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib import error, parse, request

ROOT = Path(__file__).resolve().parents[1]
HEALTH = "/v1/sys/health"
DEFAULT_KEYCLOAK_IMAGE = "localhost/booeluo/security-keycloak:local"
DEFAULT_CA_IMAGE = "localhost/booeluo/security-step-ca:local"
ALLOWED_CONFIG_KEYS = frozenset({
    "SECURITY_INSTANCE",
    "SECURITY_VAULT_URL",
    "SECURITY_VAULT_CA",
    "SECURITY_VAULT_OPERATOR_CERT",
    "SECURITY_VAULT_OPERATOR_KEY",
    "SECURITY_VAULT_WORKLOADS",
    "SECURITY_RECONCILE_PROVIDER_PATHS",
    "SECURITY_UNSEAL_DIR",
    "SECURITY_GPG_HOME",
    "SECURITY_GPG_FINGERPRINT",
    "SECURITY_GPG_PUBLIC_KEY",
    "SECURITY_GPG_PASSPHRASE_FILE",
    "SECURITY_GPG_REQUIRE_TMPFS",
    "SECURITY_OIDC_ISSUER",
    "SECURITY_OIDC_DISCOVERY_URL",
    "SECURITY_OIDC_CA",
    "SECURITY_TRUST_CA",
    "SECURITY_TRANSPORT_MODE",
    "SECURITY_EXPLICIT_PROXY_URL",
    "SECURITY_KEYCLOAK_IMAGE",
    "SECURITY_CA_IMAGE",
    "SECURITY_TMPDIR",
    "SECURITY_LOG_LINES",
    "SECURITY_READY_TIMEOUT",
    "SECURITY_CORE_SOURCE",
    "SECURITY_CORE_IMAGE",
    "SECURITY_BACKEND_SOURCE",
})
SECRET_PATH_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}(?:/[a-zA-Z0-9_-]{1,64})*$")
ALLOWED_PREFIX_PATHS = frozenset({"providers/+"})
ALLOWED_WORKLOAD_ACCESS = frozenset({"read", "write_only"})


def is_valid_secret_path(secret_path):
    return isinstance(secret_path, str) and (
        secret_path in ALLOWED_PREFIX_PATHS or bool(SECRET_PATH_RE.fullmatch(secret_path))
    )


def render_workload_policy(workload):
    secret_paths = workload.get("secret_paths") or [workload["name"]]
    access = workload.get("access", "read")
    rules = []
    for secret_path in secret_paths:
        if access == "write_only":
            rules.append(f'path "kv/data/{secret_path}" {{ capabilities = ["create", "update"] }}')
            rules.append(f'path "kv/delete/{secret_path}" {{ capabilities = ["update"] }}')
            rules.append(f'path "kv/destroy/{secret_path}" {{ capabilities = ["update"] }}')
            rules.append(f'path "kv/metadata/{secret_path}" {{ capabilities = ["read", "list"] }}')
        else:
            rules.append(f'path "kv/data/{secret_path}" {{ capabilities = ["read"] }}')
    rules.extend([
        'path "auth/token/lookup-self" { capabilities = ["read"] }',
        'path "auth/token/renew-self" { capabilities = ["update"] }',
        'path "auth/token/revoke-self" { capabilities = ["update"] }',
    ])
    return "\n".join(rules)


class Failure(RuntimeError):
    pass


def validate_instance(name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", name):
        raise Failure("instance name must match ^[a-z][a-z0-9-]{0,47}$")
    return name


def run(*argv, data=None, env=None, timeout=90):
    operation = argv[0]
    if shutil.which("rtk"):
        argv = ("rtk", "proxy", *argv)
    proc = subprocess.run(argv, input=data, capture_output=True, timeout=timeout, check=False, env=env)
    if proc.returncode:
        raise Failure(f"{operation} command failed")
    return proc.stdout


def run_capture(*argv, data=None, env=None, timeout=90):
    if shutil.which("rtk"):
        argv = ("rtk", "proxy", *argv)
    return subprocess.run(argv, input=data, capture_output=True, timeout=timeout, check=False, env=env)


def protected_path(path, directory=False, create=False):
    path = Path(path)
    if not path.is_absolute() or len(path.parts) < 2 or ".." in path.parts:
        raise Failure("protected paths must be absolute without parent traversal")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if create:
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass
            else:
                sync_directory(current.parent)
        info = current.lstat()
        last = current == path
        if info.st_uid not in (0, os.getuid()) or stat.S_ISLNK(info.st_mode):
            raise Failure("unexpected ownership or symlink in protected path")
        if not last:
            if not stat.S_ISDIR(info.st_mode) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                raise Failure("unsafe parent in protected path")
        elif info.st_uid != os.getuid() or (info.st_mode & 0o777) != (0o700 if directory else 0o600):
            raise Failure("protected path requires owner-only permissions")
        elif not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            raise Failure("unexpected protected path type")
        elif not directory and info.st_nlink != 1:
            raise Failure("hard-linked protected files are not allowed")
    return path


def load_config_file():
    raw = os.getenv("SECURITY_CONFIG")
    if not raw:
        return
    path = Path(raw)
    if not path.is_absolute() or ".." in path.parts:
        raise Failure("SECURITY_CONFIG must be an absolute path")
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise Failure("SECURITY_CONFIG must be an owned regular file")
    if info.st_mode & 0o022:
        raise Failure("SECURITY_CONFIG must not be group- or world-writable")
    seen = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped or any(ch in stripped for ch in ("'", '"', "\\", "`", "$")):
            raise Failure("invalid line in SECURITY_CONFIG")
        key, value = stripped.split("=", 1)
        if key not in ALLOWED_CONFIG_KEYS or key in seen or not value:
            raise Failure(f"unsupported or duplicate key in SECURITY_CONFIG: {key}")
        seen.add(key)
        os.environ.setdefault(key, value)


def data_root():
    default = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    path = Path(os.environ.get("SECURITY_UNSEAL_DIR") or default / "booeluo/security/openbao/unseal")
    if path == ROOT or ROOT in path.parents:
        raise Failure("unseal state must be outside the Git working tree")
    return protected_path(path, directory=True, create=True)


def durable_json(directory, filename, value):
    temporary = directory / f".state-{secrets.token_hex(8)}"
    with temporary.open("x", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, directory / filename)
    sync_directory(directory)


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_record(directory, filename):
    try:
        path = protected_path(directory / filename)
        with path.open("rb") as stream:
            content = stream.read(65537)
            if len(content) > 65536:
                raise ValueError("record too large")
            value = json.loads(content)
            if value is None:
                raise ValueError("empty record")
            return value
    except FileNotFoundError:
        return None
    except (ValueError, OSError) as exc:
        raise Failure(f"could not read {filename}; use operator recovery") from exc


@contextmanager
def locked(directory):
    path = directory / "lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        protected_path(path)
        deadline = time.monotonic() + 75
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Failure("timed out waiting for another lifecycle command")
                time.sleep(0.25)
        yield
    finally:
        os.close(fd)


class GPG:
    def __init__(self):
        raw_home = os.environ.get("SECURITY_GPG_HOME")
        if not raw_home:
            raise Failure("SECURITY_GPG_HOME is not configured; supply an approved key provider")
        home_path = Path(raw_home)
        if not home_path.exists():
            raise Failure(
                "GPG home is missing (cold host restarts clear tmpfs); repopulate from an approved key provider"
            )
        self.home = protected_path(home_path, directory=True)
        if self.home == ROOT or ROOT in self.home.parents:
            raise Failure("the GPG home must be outside the Git working tree")
        require_tmpfs = os.environ.get("SECURITY_GPG_REQUIRE_TMPFS", "").strip().lower() in {"1", "true", "yes"}
        if require_tmpfs:
            if run("findmnt", "--target", str(self.home), "--noheadings", "--output", "FSTYPE").strip() != b"tmpfs":
                raise Failure("the GPG home must be on tmpfs when SECURITY_GPG_REQUIRE_TMPFS is enabled")
        raw_passphrase_file = os.environ.get("SECURITY_GPG_PASSPHRASE_FILE", "").strip()
        if raw_passphrase_file:
            pf = protected_path(raw_passphrase_file)
            if pf == ROOT or ROOT in pf.parents:
                raise Failure("SECURITY_GPG_PASSPHRASE_FILE must be outside the Git working tree")
            if require_tmpfs and run("findmnt", "--target", str(pf), "--noheadings", "--output",
                                     "FSTYPE").strip() != b"tmpfs":
                raise Failure("the GPG passphrase file must be on tmpfs when SECURITY_GPG_REQUIRE_TMPFS is enabled")
            self.passphrase_file = pf
        else:
            self.passphrase_file = None
        self.public = protected_path(os.environ["SECURITY_GPG_PUBLIC_KEY"]).read_bytes()
        fingerprint = os.environ["SECURITY_GPG_FINGERPRINT"].upper()
        if not re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", fingerprint):
            raise Failure("configure an exact GPG recipient fingerprint")
        self.fingerprint = fingerprint

    def _pinentry_args(self):
        if self.passphrase_file is not None:
            return ("--pinentry-mode", "loopback", "--passphrase-file", str(self.passphrase_file))
        return ("--pinentry-mode", "error")

    def command(self, *args, data=b""):
        return run("gpg", "--homedir", str(self.home), "--batch", "--no-tty",
                   *self._pinentry_args(), *args, data=data)

    def ensure_secret_key(self):
        proc = run_capture("gpg", "--homedir", str(self.home), "--batch", "--no-tty",
                           "--with-colons", "--list-secret-keys", self.fingerprint)
        if proc.returncode != 0 or b"sec:" not in proc.stdout:
            raise Failure(
                "GPG secret key is not present in GPG home; repopulate from an approved key provider"
            )

    def preflight(self):
        self.ensure_secret_key()
        # Verify the configured binary public key, not merely another key already in the keyring.
        listing = self.command("--with-colons", "--show-keys", data=self.public).decode().splitlines()
        fingerprints = [line.split(":")[9] for line in listing if line.startswith("fpr:")]
        if not fingerprints or fingerprints[0] != self.fingerprint or sum(
                line.startswith("pub:") for line in listing) != 1:
            raise Failure("export does not match the configured GPG recipient")
        canary = secrets.token_bytes(32)
        encrypted = self.command("--trust-model", "always", "--recipient", self.fingerprint,
                                 "--encrypt", data=canary)
        if self._decrypt_bytes(encrypted) != canary:
            raise Failure("GPG cannot retrieve the unattended decryption key")
        return base64.b64encode(self.public).decode()

    def _decrypt_bytes(self, ciphertext):
        self.ensure_secret_key()
        proc = run_capture("gpg", "--homedir", str(self.home), "--batch", "--no-tty",
                           *self._pinentry_args(), "--decrypt", data=ciphertext)
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").lower()
            if any(marker in stderr for marker in ("pinentry", "passphrase", "operation cancelled", "inappropriate ioctl")):
                raise Failure(
                    "GPG key requires interactive unlock or external key provider; unattended unseal is unavailable"
                )
            raise Failure("GPG decryption failed; inspect key provider and encrypted unseal records")
        return proc.stdout

    def decrypt(self, ciphertext):
        plaintext = self._decrypt_bytes(base64.b64decode(ciphertext, validate=True))
        return plaintext.decode("ascii").strip()


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def https_url(origin, *, loopback_only=True, allow_path=True):
    target = parse.urlsplit(origin)
    if (target.scheme != "https" or not target.hostname
            or target.username or target.password or target.query or target.fragment):
        raise Failure("configure a valid HTTPS URL without credentials or query")
    if loopback_only and target.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise Failure("configure a loopback HTTPS URL")
    if not allow_path and target.path not in ("", "/"):
        raise Failure("OpenBao URL must not include a path")
    return origin.rstrip("/")


def local_https(origin):
    return https_url(origin, loopback_only=True, allow_path=True)


def transport_config():
    mode = os.getenv("SECURITY_TRANSPORT_MODE", "native_tls")
    proxy = os.getenv("SECURITY_EXPLICIT_PROXY_URL", "").strip()
    if mode == "native_tls":
        if proxy:
            raise Failure("SECURITY_EXPLICIT_PROXY_URL is forbidden in native_tls mode")
        return mode, None
    if mode != "explicit_proxy":
        raise Failure("SECURITY_TRANSPORT_MODE must be native_tls or explicit_proxy")
    if not proxy:
        raise Failure("SECURITY_EXPLICIT_PROXY_URL is required in explicit_proxy mode")
    target = parse.urlsplit(proxy)
    if (target.scheme != "http" or target.hostname not in {"localhost", "127.0.0.1", "::1"}
            or not target.port or target.username or target.password
            or target.path not in ("", "/") or target.query or target.fragment):
        raise Failure(
            "SECURITY_EXPLICIT_PROXY_URL must be a loopback http://host:port CONNECT tunnel endpoint"
        )
    host = f"[{target.hostname}]" if ":" in target.hostname else target.hostname
    return mode, f"http://{host}:{target.port}"


def build_https_opener(context):
    _, proxy = transport_config()
    proxies = {"https": proxy} if proxy else {}
    return request.build_opener(request.ProxyHandler(proxies), request.HTTPSHandler(context=context), NoRedirect())


class Vault:
    def __init__(self):
        mode, _ = transport_config()
        self.origin = https_url(
            os.getenv("SECURITY_VAULT_URL", "https://127.0.0.1:18200"),
            loopback_only=(mode == "native_tls"),
            allow_path=False,
        )
        ca = protected_path(os.environ["SECURITY_VAULT_CA"])
        self.cert = protected_path(os.environ["SECURITY_VAULT_OPERATOR_CERT"])
        key = protected_path(os.environ["SECURITY_VAULT_OPERATOR_KEY"])
        context = ssl.create_default_context(cafile=str(ca))
        context.load_cert_chain(self.cert, key)
        self.http = build_https_opener(context)

    def api(self, path, body=None, token=None, expected=(200,), timeout=8):
        payload = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-Vault-Token"] = token
        req = request.Request(self.origin + path, data=payload, headers=headers)
        try:
            response = self.http.open(req, timeout=timeout)
        except error.HTTPError as exc:
            response = exc
        with response:
            if response.status not in expected:
                raise Failure(f"OpenBao {path}: HTTP {response.status}")
            if response.status == 204:
                return {}
            return json.loads(response.read(65537))

    def health(self):
        return self.api(HEALTH, expected=(200, 501, 503))

    def configure_operator(self, root, workloads=()):
        self.api("/v1/sys/auth/cert", {"type": "cert"}, root, (204,))
        self.api("/v1/sys/mounts/kv", {"type": "kv", "options": {"version": "2"}}, root, (204,))
        self.api("/v1/sys/mounts/pki", {"type": "pki"}, root, (204,))
        self.api("/v1/sys/policies/acl/backend-example", {
            "policy": (ROOT / "deploy/openbao/policies/backend-example.hcl").read_text(),
        }, root, (204,))
        for workload, certificate in workloads:
            name = workload["name"]
            self.api(f"/v1/sys/policies/acl/workload-{name}", {
                "policy": render_workload_policy(workload),
            }, root, (204,))
            self.api(f"/v1/auth/cert/certs/{name}", {
                "certificate": certificate, "allowed_uri_sans": [workload["uri_san"]],
                "token_policies": [f"workload-{name}"], "token_no_default_policy": True,
                "token_ttl": workload["token_ttl"], "token_max_ttl": workload["token_max_ttl"],
                "token_explicit_max_ttl": workload["token_max_ttl"],
            }, root, (204,))
        operator_policy = (ROOT / "deploy/openbao/policies/operator.hcl").read_text()
        for workload, _ in workloads:
            secret_paths = workload.get("secret_paths") or [workload["name"]]
            for secret_path in secret_paths:
                operator_policy += f'\npath "kv/data/{secret_path}" {{ capabilities = ["create", "update"] }}\n'
                operator_policy += f'path "kv/delete/{secret_path}" {{ capabilities = ["update"] }}\n'
                operator_policy += f'path "kv/metadata/{secret_path}" {{ capabilities = ["read"] }}\n'
        operator_policy += '\npath "sys/policies/acl/workload-*" { capabilities = ["create", "read", "update", "delete"] }\n'
        operator_policy += 'path "auth/cert/certs/*" { capabilities = ["create", "read", "update", "delete"] }\n'
        self.api("/v1/sys/policies/acl/security-operator", {"policy": operator_policy}, root, (204,))
        self.api("/v1/auth/cert/certs/security-operator", {
            "certificate": self.cert.read_text(), "token_policies": ["security-operator"],
            "token_no_default_policy": True, "token_ttl": "5m", "token_max_ttl": "10m",
        }, root, (204,))
        operator = self.api("/v1/auth/cert/login", {"name": "security-operator"})["auth"]["client_token"]
        try:
            self.api("/v1/sys/auth", token=operator)
            self.api("/v1/sys/audit", token=operator)
            self.api("/v1/auth/token/revoke-self", {}, root, (204,))
            self.api("/v1/auth/token/lookup-self", token=root, expected=(403,))
        finally:
            self.api("/v1/auth/token/revoke-self", {}, operator, (204,))

    def reconcile_workloads(self, workloads=()):
        operator = self.api("/v1/auth/cert/login", {"name": "security-operator"})["auth"]["client_token"]
        try:
            for workload, certificate in workloads:
                name = workload["name"]
                try:
                    self.api(f"/v1/sys/policies/acl/workload-{name}", {
                        "policy": render_workload_policy(workload),
                    }, operator, (204,))
                except Failure as exc:
                    hint = ""
                    if "HTTP 403" in str(exc):
                        hint = " (operator policy may predate workload reconciliation support)"
                    raise Failure(f"OpenBao reconcile failed for workload '{name}' policy: {exc}{hint}") from exc
                try:
                    self.api(f"/v1/auth/cert/certs/{name}", {
                        "certificate": certificate, "allowed_uri_sans": [workload["uri_san"]],
                        "token_policies": [f"workload-{name}"], "token_no_default_policy": True,
                        "token_ttl": workload["token_ttl"], "token_max_ttl": workload["token_max_ttl"],
                        "token_explicit_max_ttl": workload["token_max_ttl"],
                    }, operator, (204,))
                except Failure as exc:
                    hint = ""
                    if "HTTP 403" in str(exc):
                        hint = " (operator policy may predate workload reconciliation support)"
                    raise Failure(f"OpenBao reconcile failed for workload '{name}' cert role: {exc}{hint}") from exc
        finally:
            try:
                self.api("/v1/auth/token/revoke-self", {}, operator, (204,))
            except Exception:
                pass


def unseal(vault, gpg, encrypted_shares):
    if not isinstance(encrypted_shares, list) or len(encrypted_shares) != 3:
        raise Failure("invalid encrypted share set; use operator recovery")
    clear = [gpg.decrypt(value) for value in encrypted_shares[:2]]
    for share in clear:
        if not re.fullmatch(r"[0-9A-Fa-f]{64}|[0-9A-Fa-f]{66}", share) and len(
                base64.b64decode(share, validate=True)) not in (32, 33):
            raise Failure("invalid decrypted share; use operator recovery")
    # Reset only in-memory Shamir progress; this never changes persisted keys.
    vault.api("/v1/sys/unseal", {"reset": True})
    for share in clear:
        result = vault.api("/v1/sys/unseal", {"key": share})
    if result.get("sealed"):
        raise Failure("stored shares did not unseal this instance; use operator recovery")


def share_digest(shares):
    return hashlib.sha256(json.dumps(shares, separators=(",", ":")).encode()).hexdigest()


def canonical_workloads_digest(workloads):
    normalized = []
    for record, pem in sorted(workloads, key=lambda pair: pair[0]["name"]):
        normalized.append({
            "name": record["name"],
            "uri_san": record["uri_san"],
            "access": record.get("access", "read"),
            "token_ttl": record.get("token_ttl", 900),
            "token_max_ttl": record.get("token_max_ttl", 1800),
            "secret_paths": list(record.get("secret_paths") or [record["name"]]),
            "ca_pem_sha256": hashlib.sha256(pem.strip().encode("utf-8")).hexdigest(),
        })
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _workloads_match(state, workloads):
    if state.get("workloads_sha256", share_digest([])) == share_digest(workloads):
        return True
    recorded_canonical = state.get("workloads_canonical_sha256")
    if isinstance(recorded_canonical, str) and recorded_canonical == canonical_workloads_digest(workloads):
        return True
    return False


def validate_ca_bundle(pem):
    if "PRIVATE KEY" in pem:
        raise Failure("workload trust file must contain certificates only")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    if not blocks or len(blocks) > 8:
        raise Failure("workload trust file must contain 1 to 8 CA certificates")
    for block in blocks:
        cert_bytes = (block + "\n").encode()
        run("openssl", "x509", "-noout", "-checkend", "0", data=cert_bytes)
        constraints = run("openssl", "x509", "-noout", "-ext", "basicConstraints", data=cert_bytes)
        if b"CA:TRUE" not in constraints:
            raise Failure("workload trust file must contain only CA certificates")


def configured_workloads():
    path = os.getenv("SECURITY_VAULT_WORKLOADS")
    if not path:
        return []
    document = json.loads(protected_path(path).read_text())
    if not isinstance(document, dict) or set(document) != {"workloads"}:
        raise Failure("invalid workload configuration")
    records = document["workloads"]
    if not isinstance(records, list) or len(records) > 32:
        raise Failure("configure at most 32 workload roles")
    workloads = []
    names = {"security-operator", "backend-example"}
    identities = set()
    claimed_paths = set()
    for item in records:
        if not isinstance(item, dict) or not {"name", "uri_san", "ca_file"} <= set(item) <= {
                "name", "uri_san", "ca_file", "token_ttl", "token_max_ttl", "secret_paths", "access"}:
            raise Failure("invalid workload record")
        name, identity = item["name"], item["uri_san"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name) or name in names:
            raise Failure("invalid or duplicate workload role")
        if (not isinstance(identity, str) or identity in identities or not re.fullmatch(
                r"spiffe://[a-z0-9][a-z0-9.-]*/[A-Za-z0-9._~/-]+", identity)):
            raise Failure("workload role requires a unique, exact URI SAN")
        access = item.get("access", "read")
        if access not in ALLOWED_WORKLOAD_ACCESS:
            raise Failure("workload access must be 'read' or 'write_only'")
        ttl, maximum = item.get("token_ttl", 900), item.get("token_max_ttl", 1800)
        if type(ttl) is not int or type(maximum) is not int or not 1 <= ttl <= maximum <= 3600:
            raise Failure("workload token TTL must be bounded to at most one hour")
        raw_paths = item.get("secret_paths")
        if raw_paths is None:
            secret_paths = [name]
        else:
            if not isinstance(raw_paths, list) or not 1 <= len(raw_paths) <= 64:
                raise Failure("workload secret_paths must be a list of 1 to 64 exact KV paths")
            secret_paths = []
            for secret_path in raw_paths:
                if not is_valid_secret_path(secret_path) or secret_path in secret_paths:
                    raise Failure("workload secret_paths must contain unique, exact relative KV paths or providers/+ without wildcards")
                secret_paths.append(secret_path)
        for secret_path in secret_paths:
            key = (access, secret_path)
            if key in claimed_paths:
                raise Failure("workload secret_paths must not overlap across distinct workload roles with the same access")
            claimed_paths.add(key)
        ca = protected_path(item["ca_file"])
        pem = ca.read_text()
        validate_ca_bundle(pem)
        names.add(name)
        identities.add(identity)
        record = item | {"token_ttl": ttl, "token_max_ttl": maximum, "access": access}
        if raw_paths is not None:
            record["secret_paths"] = secret_paths
        workloads.append((record, pem))
    return workloads


def can_reconcile_provider_paths(state, workloads):
    """Only migrate the exact historic two-role policy, after operator opt-in.

    Reconstruct its previous digest; changes to roles, SANs, CA, TTLs or
    unrelated paths must still go through explicit operator reconciliation.
    """
    if os.getenv("SECURITY_RECONCILE_PROVIDER_PATHS") != "1" or len(workloads) != 2:
        return False
    expected = {"backend-provider-reader": "read", "backend-credential-writer": "write_only"}
    if {record["name"]: record["access"] for record, _ in workloads} != expected:
        return False
    if any(record.get("secret_paths") != ["providers/+"] for record, _ in workloads):
        return False
    legacy = [(record | {"secret_paths": ["providers/default"]}, pem) for record, pem in workloads]
    recorded_sha = state.get("workloads_sha256")
    if recorded_sha in (share_digest(legacy), share_digest(list(reversed(legacy)))):
        return True
    recorded_canonical = state.get("workloads_canonical_sha256")
    if isinstance(recorded_canonical, str) and recorded_canonical == canonical_workloads_digest(legacy):
        return True
    return False


def verify_initialized_vault(directory, vault, state, shares, health):
    if not isinstance(state, dict) or state.get("bootstrap_complete") is not True or shares is None:
        raise Failure("initialized OpenBao without complete local state; use operator recovery")
    if state.get("shares_sha256") != share_digest(shares):
        raise Failure("encrypted shares differ from the bootstrap record; use operator recovery")
    if health["sealed"]:
        unseal(vault, GPG(), shares)
        health = wait_for(lambda: vault.api(HEALTH), "OpenBao active node")
    if health["sealed"] or health.get("cluster_id") != state.get("cluster_id") or not state.get("cluster_id"):
        raise Failure("OpenBao cluster does not match local state; use operator recovery")


def ensure_vault(directory, vault, bootstrap, *, allow_reconcile=True):
    workloads = configured_workloads()
    state = read_record(directory, "instance.json")
    progress = read_record(directory, "bootstrap-pending.json")
    shares = read_record(directory, "shares.json")
    health = wait_for(vault.health, "OpenBao listener")
    if progress is not None:
        if state is not None and shares is not None and progress == {"pending": True}:
            # The final durable commit succeeded, but the pending marker may not have been removed.
            if not isinstance(state, dict) or state.get("bootstrap_complete") is not True:
                raise Failure("interrupted OpenBao bootstrap; use operator recovery")
        else:
            raise Failure("interrupted OpenBao bootstrap; use operator recovery")
    if health["initialized"]:
        if not isinstance(state, dict) or state.get("bootstrap_complete") is not True or shares is None:
            raise Failure("initialized OpenBao without complete local state; use operator recovery")
        if state.get("shares_sha256") != share_digest(shares):
            raise Failure("encrypted shares differ from the bootstrap record; use operator recovery")
        changed = not _workloads_match(state, workloads)
        if changed and (not allow_reconcile or progress is not None or not can_reconcile_provider_paths(state, workloads)):
            raise Failure("workload roles changed; reconcile the initialized instance before starting")
        verify_initialized_vault(directory, vault, state, shares, health)
        if changed:
            vault.reconcile_workloads(workloads)
            state["workloads_sha256"] = share_digest(workloads)
            state["workloads_canonical_sha256"] = canonical_workloads_digest(workloads)
            durable_json(directory, "instance.json", state)
            print("OpenBao: managed provider path policies reconciled")
        return
    if shares is not None or state is not None or not bootstrap:
        raise Failure("uninitialized OpenBao; local state exists or bootstrap was not requested")

    gpg = GPG()
    recipient = gpg.preflight()
    durable_json(directory, "bootstrap-pending.json", {"pending": True})
    # HTTP and local state are not a transaction. Never retry init after an ambiguous response.
    response = vault.api("/v1/sys/init", {"secret_shares": 3, "secret_threshold": 2,
                         "pgp_keys": [recipient] * 3, "root_token_pgp_key": recipient}, timeout=40)
    ciphertexts = response["keys_base64"]
    if not isinstance(ciphertexts, list) or len(ciphertexts) != 3 or any(
            len(base64.b64decode(item, validate=True)) < 100 for item in ciphertexts):
        raise Failure("OpenBao did not return an encrypted share set")
    durable_json(directory, "shares.json", ciphertexts)
    unseal(vault, gpg, ciphertexts)
    health = wait_for(lambda: vault.api(HEALTH), "OpenBao active node")
    vault.configure_operator(gpg.decrypt(response["root_token"]), workloads)
    if health["sealed"] or not health.get("cluster_id"):
        raise Failure("OpenBao is not ready after bootstrap")
    durable_json(directory, "instance.json", {
        "cluster_id": health["cluster_id"],
        "shares_sha256": share_digest(ciphertexts),
        "workloads_sha256": share_digest(workloads),
        "workloads_canonical_sha256": canonical_workloads_digest(workloads),
        "bootstrap_complete": True,
    })
    (directory / "bootstrap-pending.json").unlink()
    sync_directory(directory)


def ready_timeout():
    raw = os.getenv("SECURITY_READY_TIMEOUT", "90")
    if not re.fullmatch(r"[1-9][0-9]{0,2}", raw) or int(raw) > 600:
        raise Failure("SECURITY_READY_TIMEOUT must be 1..600 seconds")
    return int(raw)


def wait_for(probe, label):
    deadline = time.monotonic() + ready_timeout()
    while True:
        try:
            return probe()
        except (OSError, Failure, ValueError):
            if time.monotonic() >= deadline:
                raise Failure(f"{label} did not become ready") from None
            time.sleep(1)


def oidc_ready():
    mode, _ = transport_config()
    discovery_override = os.getenv("SECURITY_OIDC_DISCOVERY_URL", "").strip()
    issuer = https_url(
        os.getenv("SECURITY_OIDC_ISSUER", "https://localhost:18443/realms/booeluo"),
        loopback_only=(mode == "native_tls" and not discovery_override),
        allow_path=True,
    )
    discovery_base = (
        https_url(discovery_override, loopback_only=(mode == "native_tls"), allow_path=True)
        if discovery_override else issuer
    )
    ca = protected_path(os.environ["SECURITY_OIDC_CA"])
    context = ssl.create_default_context(cafile=str(ca))
    client = build_https_opener(context)
    with client.open(discovery_base + "/.well-known/openid-configuration", timeout=5) as response:
        discovery = json.loads(response.read(65537))
    if discovery.get("issuer") != issuer:
        raise Failure("Keycloak discovery issuer mismatch")
    jwks_uri = discovery.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri.startswith(issuer + "/"):
        raise Failure("Keycloak discovery jwks_uri mismatch")
    jwks_fetch_url = (
        discovery_base + jwks_uri.removeprefix(issuer)
        if discovery_override else jwks_uri
    )
    with client.open(jwks_fetch_url, timeout=5) as response:
        keys = json.loads(response.read(65537)).get("keys", [])
    rs256_keys = [key for key in keys if key.get("kty") == "RSA" and key.get("use") == "sig"
                  and key.get("alg") in (None, "RS256")]
    if not rs256_keys:
        raise Failure("Keycloak JWKS has no RS256 signing key")
    return len(rs256_keys)


def verify_rootless():
    if os.geteuid() == 0 or any(os.getenv(key) for key in ("CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST")):
        raise Failure("Security requires local Rootless Podman")
    if run("podman", "info", "--format", "{{.Host.Security.Rootless}}").strip() != b"true":
        raise Failure("Security requires local Rootless Podman")


def quadlet_paths(instance):
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    unit_root = config_home / "containers/systemd"
    state_root = config_home / "containers/security-lifecycle"
    destination = unit_root / instance
    return unit_root, state_root, destination


def is_managed(instance):
    _, state_root, destination = quadlet_paths(instance)
    if not destination.is_symlink():
        return False
    target = Path(os.readlink(destination))
    return (
        target.parent == state_root
        and target.name.startswith(f"{instance}.")
        and (destination / ".booeluo-security-lifecycle").is_file()
    )


def verify_owned_units(instance):
    _, state_root, _ = quadlet_paths(instance)
    for component, suffix in (
        ("openbao", "openbao.container"),
        ("keycloak", "keycloak.container"),
        ("db", "db.container"),
        ("step-ca", "step-ca.container"),
        ("spiffe", "spiffe.container"),
        ("ca-rotation", "ca-rotation.service"),
    ):
        unit = f"{instance}-{component}.service"
        source = run_capture("systemctl", "--user", "show", "-p", "SourcePath", "--value", unit)
        if source.returncode != 0:
            raise Failure(f"cannot inspect unit {unit}")
        source_path = source.stdout.decode().strip()
        if not source_path:
            load_state = run_capture("systemctl", "--user", "show", "-p", "LoadState", "--value", unit)
            if load_state.stdout.decode().strip() != "not-found":
                raise Failure(f"refusing to manage foreign unit {unit}")
            continue
        p = Path(source_path).resolve()
        if not (p.parent.parent == state_root and p.parent.name.startswith(f"{instance}.")
                and p.name == f"{instance}-{suffix}"
                and (p.parent / ".booeluo-security-lifecycle").is_file()):
            raise Failure(f"refusing to manage unit {unit} from another deployment")


def verify_owned_containers(instance):
    for component in ("openbao", "keycloak", "db", "step-ca", "spiffe"):
        name = f"systemd-{instance}-{component}"
        proc = run_capture("podman", "container", "exists", name)
        if proc.returncode == 0:
            owner = run("podman", "inspect", "--type", "container",
                        "--format", '{{index .Config.Labels "io.booeluo.security.instance"}}', name).decode().strip()
            if owner != instance:
                raise Failure(f"refusing to replace foreign container {name}")
        elif proc.returncode != 1:
            raise Failure(f"cannot inspect container {name}")


def discover_units(instance):
    _, _, destination = quadlet_paths(instance)
    managed = is_managed(instance)
    components = []
    for component in ("db", "keycloak", "openbao", "step-ca", "spiffe"):
        unit = f"{instance}-{component}.service"
        if managed:
            if (destination / f"{instance}-{component}.container").is_file():
                components.append((component, unit))
        else:
            load = run_capture("systemctl", "--user", "show", "-p", "LoadState", "--value", unit)
            if load.returncode == 0 and load.stdout.decode().strip() not in ("", "not-found"):
                components.append((component, unit))
    if not components and instance == "security":
        return [("db", "security-db.service"), ("keycloak", "security-keycloak.service"),
                ("openbao", "security-openbao.service")]
    return components


def unit_state(unit):
    proc = run_capture("systemctl", "--user", "is-active", unit)
    state = proc.stdout.decode().strip() or "unknown"
    return state


def install_quadlets(instance, source_dir):
    source = Path(source_dir).resolve(strict=True)
    if not source.is_dir() or source.is_symlink():
        raise Failure("--from must be a rendered Quadlet directory")
    unit_root, state_root, destination = quadlet_paths(instance)
    if (destination.exists() or destination.is_symlink()) and not is_managed(instance):
        raise Failure(f"unmanaged Quadlet destination exists: {destination}")
    verify_owned_units(instance)
    verify_owned_containers(instance)
    services = [
        f"{instance}-{component}.service"
        for component in ("db", "keycloak", "openbao", "step-ca", "spiffe")
        if (source / f"{instance}-{component}.container").is_file()
    ]
    if not services:
        raise Failure(f"no {instance}-*.container Quadlets found in {source}")
    verify_env = os.environ.copy()
    verify_env["QUADLET_UNIT_DIRS"] = str(source)
    run("systemd-analyze", "--user", "--generators=true", "verify", *services, env=verify_env)
    unit_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    stage = Path(tempfile.mkdtemp(prefix=f"{instance}.", dir=state_root))
    os.chmod(stage, 0o700)
    pending = None
    try:
        for entry in source.iterdir():
            if not entry.is_file() or entry.is_symlink():
                raise Failure(f"unexpected entry in rendered Quadlet directory: {entry.name}")
            target = stage / entry.name
            shutil.copyfile(entry, target)
            target.chmod(0o600)
        marker = stage / ".booeluo-security-lifecycle"
        marker.write_text(instance + "\n", encoding="utf-8")
        marker.chmod(0o600)
        # Podman 4.9 does not descend into symlinked subdirectories. Publish
        # individual Quadlet links while retaining the atomic generation pointer.
        for entry in stage.iterdir():
            if entry.suffix not in (".container", ".network", ".volume", ".image", ".kube"):
                continue
            if not entry.name.startswith(f"{instance}-"):
                raise Failure("unexpected Quadlet instance prefix")
            link = unit_root / entry.name
            expected = destination / entry.name
            if link.exists() or link.is_symlink():
                if not link.is_symlink() or Path(os.readlink(link)) != expected:
                    raise Failure(f"refusing to replace foreign Quadlet {link}")
            else:
                link.symlink_to(expected)
        pending = state_root / f".{instance}.{secrets.token_hex(6)}.link"
        pending.symlink_to(stage)
        os.replace(pending, destination)
        pending = None
        run("systemctl", "--user", "daemon-reload")
        verify_owned_units(instance)
        for unit in services:
            load = run_capture("systemctl", "--user", "show", "-p", "LoadState", "--value", unit)
            if load.returncode or load.stdout.strip() != b"loaded":
                raise Failure(f"generated unit {unit} is not loaded")
        print(f"Installed Quadlets for {instance}: {', '.join(services)}")
    except Exception:
        if pending and pending.is_symlink():
            pending.unlink(missing_ok=True)
        if not (destination.is_symlink() and Path(os.readlink(destination)) == stage):
            shutil.rmtree(stage, ignore_errors=True)
        raise


def uninstall_quadlets(instance):
    _, state_root, destination = quadlet_paths(instance)
    if not destination.exists() and not destination.is_symlink():
        return
    if not is_managed(instance):
        raise Failure(f"refusing to remove unmanaged Quadlet destination: {destination}")
    verify_owned_units(instance)
    units = [unit for _, unit in discover_units(instance)]
    for unit in reversed(units):
        run_capture("systemctl", "--user", "stop", unit)
    for link in destination.parent.glob(f"{instance}-*"):
        if link.is_symlink() and Path(os.readlink(link)) == destination / link.name:
            link.unlink()
    destination.unlink()
    if state_root.is_dir():
        for entry in state_root.iterdir():
            if entry.is_dir() and entry.name.startswith(f"{instance}.") and (entry / ".booeluo-security-lifecycle").is_file():
                shutil.rmtree(entry)
    run("systemctl", "--user", "daemon-reload")
    print(f"Removed managed Quadlets for {instance}")


def parse_containerfile_refs(containerfile):
    refs = []
    for line in containerfile.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^(?:ARG\s+[A-Z0-9_]+=|FROM\s+)(\S+@sha256:[0-9a-f]{64})", line.strip())
        if match:
            refs.append(match.group(1))
    return list(dict.fromkeys(refs))


def build_images():
    verify_rootless()
    kc_tag = os.getenv("SECURITY_KEYCLOAK_IMAGE", DEFAULT_KEYCLOAK_IMAGE)
    ca_tag = os.getenv("SECURITY_CA_IMAGE", DEFAULT_CA_IMAGE)
    kc_containerfile = ROOT / "deploy/keycloak/Containerfile"
    ca_containerfile = ROOT / "deploy/pki/Containerfile"
    for label, tag, containerfile, context_dir, timeout in (
        ("Keycloak", kc_tag, kc_containerfile, ROOT / "deploy/keycloak", 600),
        ("step-ca", ca_tag, ca_containerfile, ROOT / "deploy/pki", 300),
    ):
        for ref in parse_containerfile_refs(containerfile):
            if run_capture("podman", "image", "exists", ref).returncode != 0:
                raise Failure(f"missing local base image {ref}; pull the reviewed digest before make build")
        proc = subprocess.run([
            "podman", "build", "--network=none", "--pull=never", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "-t", tag,
            "-f", str(containerfile), str(context_dir),
        ], timeout=timeout, check=False)
        if proc.returncode != 0:
            raise Failure(f"{label} image build failed")
        image_id = run("podman", "image", "inspect", "--format", "{{.Id}}", tag).decode().strip()
        print(f"Built {label} image: {tag} ({image_id})", flush=True)


def run_tests():
    verify_rootless()
    tmpdir = Path(os.getenv("SECURITY_TMPDIR", "/tmp"))
    if not tmpdir.is_dir() or run("findmnt", "--target", str(tmpdir), "--noheadings", "--output", "FSTYPE").strip() != b"tmpfs":
        raise Failure(f"SECURITY_TMPDIR must be an existing tmpfs directory: {tmpdir}")
    kc_ref = os.getenv("SECURITY_KEYCLOAK_IMAGE", DEFAULT_KEYCLOAK_IMAGE)
    ca_ref = os.getenv("SECURITY_CA_IMAGE", DEFAULT_CA_IMAGE)
    if run_capture("podman", "image", "exists", kc_ref).returncode != 0:
        raise Failure(f"missing Keycloak image {kc_ref}; run make build first")
    if run_capture("podman", "image", "exists", ca_ref).returncode != 0:
        raise Failure(f"missing step-ca image {ca_ref}; run make build first")
    kc_id = run("podman", "image", "inspect", "--format", "{{.Id}}", kc_ref).decode().strip()
    ca_id = run("podman", "image", "inspect", "--format", "{{.Id}}", ca_ref).decode().strip()

    for label, argv in (
        ("Security acceptance", [sys.executable, "-B", str(ROOT / "tests/acceptance.py"),
                                 "--tmpdir", str(tmpdir), "--keycloak-image", kc_id]),
        ("PKI acceptance", [sys.executable, "-B", str(ROOT / "tests/pki_acceptance.py"),
                            "--tmpdir", str(tmpdir), "--ca-image", ca_id, "--keycloak-image", kc_id]),
    ):
        print(f"=== Running {label} ===", flush=True)
        proc = subprocess.run(argv, check=False)
        if proc.returncode != 0:
            raise Failure(f"{label} failed with exit code {proc.returncode}")

    core_source = os.getenv("SECURITY_CORE_SOURCE")
    core_image = os.getenv("SECURITY_CORE_IMAGE")
    core_id = None
    if core_source and core_image:
        core_id = run("podman", "image", "inspect", "--format", "{{.Id}}", core_image).decode().strip()
        print("=== Running Core interoperability acceptance ===", flush=True)
        proc = subprocess.run([
            sys.executable, "-B", str(ROOT / "tests/core_acceptance.py"),
            "--tmpdir", str(tmpdir), "--core-source", core_source,
            "--core-image", core_id, "--keycloak-image", kc_id,
        ], check=False)
        if proc.returncode != 0:
            raise Failure(f"Core interoperability acceptance failed with exit code {proc.returncode}")

    backend_source = os.getenv("SECURITY_BACKEND_SOURCE")
    if backend_source:
        backend_argv = [
            sys.executable, "-B", str(ROOT / "tests/backend_acceptance.py"),
            "--tmpdir", str(tmpdir), "--backend-source", backend_source,
            "--keycloak-image", kc_id,
        ]
        if core_source and core_id:
            backend_argv += ["--core-source", core_source, "--core-image", core_id]
        print("=== Running Backend peer interoperability acceptance ===", flush=True)
        proc = subprocess.run(backend_argv, check=False)
        if proc.returncode != 0:
            raise Failure(f"Backend peer interoperability acceptance failed with exit code {proc.returncode}")


def report_status(instance, components, *, as_json=False):
    mode, _ = transport_config()
    by_name = dict(components)
    aggregate = True
    payload = {
        "schema_version": 1,
        "instance": instance,
        "transport_mode": mode,
        "components": {},
    }
    lines = []
    if "openbao" in by_name:
        unit = by_name["openbao"]
        svc = unit_state(unit)
        live = svc == "active"
        try:
            health = Vault().health()
            ready = health["initialized"] and not health["sealed"]
            lines.append(
                f"OpenBao: unit={svc} liveness={'up' if live else 'down'} "
                f"initialized={health['initialized']} sealed={health['sealed']} "
                f"capability={'ready' if ready else 'unavailable'} ready={'yes' if ready else 'no'}"
            )
            payload["components"]["openbao"] = {
                "unit": unit, "unit_state": svc, "liveness": "up" if live else "down",
                "initialized": bool(health["initialized"]), "sealed": bool(health["sealed"]),
                "capabilities": {"secrets": "ready" if ready else "unavailable"},
                "ready": bool(ready),
            }
            aggregate = aggregate and ready
        except (Failure, OSError, ValueError, KeyError):
            lines.append(
                f"OpenBao: unit={svc} liveness={'up' if live else 'down'} "
                f"capability=unavailable ready=no (listener unavailable)"
            )
            payload["components"]["openbao"] = {
                "unit": unit, "unit_state": svc, "liveness": "up" if live else "down",
                "initialized": None, "sealed": None,
                "capabilities": {"secrets": "unavailable"},
                "ready": False,
            }
            aggregate = False
    if "db" in by_name:
        unit = by_name["db"]
        svc = unit_state(unit)
        ready = svc == "active"
        lines.append(f"IdentityDB: unit={svc} liveness={'up' if ready else 'down'} ready={'yes' if ready else 'no'}")
        payload["components"]["db"] = {
            "unit": unit, "unit_state": svc, "liveness": "up" if ready else "down", "ready": ready,
        }
        aggregate = aggregate and ready
    if "keycloak" in by_name:
        unit = by_name["keycloak"]
        svc = unit_state(unit)
        live = svc == "active"
        try:
            key_count = oidc_ready()
            lines.append(
                f"Keycloak: unit={svc} liveness={'up' if live else 'down'} "
                f"discovery=ready jwks_rs256_keys={key_count} capability=ready ready=yes"
            )
            payload["components"]["keycloak"] = {
                "unit": unit, "unit_state": svc, "liveness": "up" if live else "down",
                "discovery": "ready", "jwks_rs256_keys": key_count,
                "capabilities": {"oidc": "ready"}, "ready": True,
            }
        except (Failure, OSError, ValueError, KeyError):
            lines.append(
                f"Keycloak: unit={svc} liveness={'up' if live else 'down'} "
                f"discovery=unavailable capability=unavailable ready=no"
            )
            payload["components"]["keycloak"] = {
                "unit": unit, "unit_state": svc, "liveness": "up" if live else "down",
                "discovery": "unavailable", "jwks_rs256_keys": 0,
                "capabilities": {"oidc": "unavailable"}, "ready": False,
            }
            aggregate = False
    for extra, label in (("step-ca", "StepCA"), ("spiffe", "SpiffeHelper")):
        if extra in by_name:
            unit = by_name[extra]
            svc = unit_state(unit)
            ready = svc == "active"
            lines.append(f"{label}: unit={svc} liveness={'up' if ready else 'down'} ready={'yes' if ready else 'no'}")
            payload["components"][extra] = {
                "unit": unit, "unit_state": svc, "liveness": "up" if ready else "down", "ready": ready,
            }
            aggregate = aggregate and ready
    payload["aggregate"] = "ready" if aggregate else "degraded"
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        lines.append(f"Transport: {mode}")
        lines.append(f"Aggregate: {'ready' if aggregate else 'degraded'}")
        print("\n".join(lines))
    return 0 if aggregate else 1


_LOG_SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S),
     "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-vault-token\s*[:=]\s*)[^\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9._-]{8,}\b"), "[REDACTED VAULT TOKEN]"),
    (re.compile(r"(?i)((?:client_secret|password|passphrase|api_key|refresh_token|access_token|root_token)\s*[:=]\s*\"?)[^\s\"',;&]+"),
     r"\1[REDACTED]"),
)


def redact_log_text(text):
    redacted = text
    for pattern, repl in _LOG_SECRET_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


def show_logs(instance, components):
    raw_lines = os.getenv("SECURITY_LOG_LINES", "100")
    if not re.fullmatch(r"[1-9][0-9]{0,3}", raw_lines):
        raise Failure("SECURITY_LOG_LINES must be 1..9999")
    units = [unit for _, unit in components]
    if not units:
        raise Failure(f"no installed units found for instance {instance}")
    argv = ["journalctl", "--user", "--no-pager", "-n", raw_lines]
    for unit in units:
        argv += ["-u", unit]
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    if proc.stdout:
        sys.stdout.write(redact_log_text(proc.stdout))
    if proc.stderr:
        sys.stderr.write(redact_log_text(proc.stderr))
    return proc.returncode


def export_trust(output_path=None):
    ca_source = os.getenv("SECURITY_TRUST_CA") or os.getenv("SECURITY_OIDC_CA") or os.getenv("SECURITY_VAULT_CA")
    if not ca_source:
        raise Failure("configure SECURITY_TRUST_CA, SECURITY_OIDC_CA, or SECURITY_VAULT_CA before export-trust")
    source_path = Path(ca_source)
    if not source_path.is_file() or source_path.is_symlink():
        raise Failure("trust CA source must be a regular file")
    pem = source_path.read_text(encoding="utf-8")
    validate_ca_bundle(pem)
    exported = str(source_path)
    if output_path:
        dest = Path(output_path)
        if dest == ROOT or ROOT in dest.resolve(strict=False).parents:
            raise Failure("export-trust output must be outside the Git working tree")
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        tmp = dest.parent / f".ca-export-{secrets.token_hex(6)}"
        with tmp.open("x", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(pem)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, dest)
        exported = str(dest)
    issuer = os.getenv("SECURITY_OIDC_ISSUER", "https://localhost:18443/realms/booeluo")
    vault_url = os.getenv("SECURITY_VAULT_URL", "https://127.0.0.1:18200")
    print(json.dumps({
        "ca_bundle": exported,
        "oidc_issuer": issuer,
        "openbao_url": vault_url,
        "spiffe_identities": {
            "backend": "spiffe://security.example.internal/workload/backend",
            "core": "spiffe://security.example.internal/workload/core",
            "frontend": "spiffe://security.example.internal/workload/frontend",
        },
    }, indent=2))


def _realm_sync_token(client, base_url, realm, client_id, client_secret):
    token_url = f"{base_url}/realms/{realm}/protocol/openid-connect/token"
    body = parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }).encode("utf-8")
    req = request.Request(token_url, data=body, headers={
        "Content-Type": "application/x-www-form-urlencoded",
    })
    with client.open(req, timeout=10) as response:
        payload = json.loads(response.read(65537))
    token = payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise Failure("Keycloak service account did not return an access token")
    return token


def _kc_admin_request(client, base_url, token, method, path, body=None, expected=(200,)):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        response = client.open(req, timeout=10)
    except error.HTTPError as exc:
        response = exc
    with response:
        if response.status not in expected:
            raise Failure(f"Keycloak admin {method} {path}: HTTP {response.status}")
        raw = response.read(65537)
        if not raw or response.status == 204:
            return None
        return json.loads(raw)


def _kc_client_context(realm_base_url=None):
    mode, _ = transport_config()
    discovery_override = os.getenv("SECURITY_OIDC_DISCOVERY_URL", "").strip()
    issuer = https_url(
        os.getenv("SECURITY_OIDC_ISSUER", "https://localhost:18443/realms/booeluo"),
        loopback_only=(mode == "native_tls" and not discovery_override),
        allow_path=True,
    )
    if "/realms/" not in issuer:
        raise Failure("SECURITY_OIDC_ISSUER must include /realms/<realm>")
    default_base, realm = issuer.rsplit("/realms/", 1)
    if realm_base_url:
        base_url = https_url(realm_base_url, loopback_only=(mode == "native_tls"), allow_path=False)
    elif discovery_override and "/realms/" in discovery_override:
        base_url = https_url(discovery_override.rsplit("/realms/", 1)[0], loopback_only=(mode == "native_tls"), allow_path=False)
    else:
        base_url = default_base
    ca = protected_path(os.environ["SECURITY_OIDC_CA"])
    context = ssl.create_default_context(cafile=str(ca))
    return build_https_opener(context), base_url, realm


def sync_clients_cmd(realm_file, client_secret_file, realm_base_url=None, client_id="booeluo-realm-sync"):
    secret_val = protected_path(client_secret_file).read_text(encoding="utf-8").strip()
    if not secret_val:
        raise Failure("client secret file is empty")
    realm_doc = json.loads(Path(realm_file).read_text(encoding="utf-8"))
    targets = {
        item["clientId"]: item
        for item in realm_doc.get("clients", [])
        if item.get("clientId") in {"core-browser", "frontend-gateway"}
    }
    client, base_url, realm = _kc_client_context(realm_base_url)
    token = _realm_sync_token(client, base_url, realm, client_id, secret_val)
    updated = []
    for cid, desired in sorted(targets.items()):
        query = parse.urlencode({"clientId": cid})
        found = _kc_admin_request(client, base_url, token, "GET", f"/admin/realms/{realm}/clients?{query}")
        if not found:
            continue
        current = found[0]
        changed = False
        for field in ("redirectUris", "webOrigins", "secret"):
            if field in desired and current.get(field) != desired[field]:
                current[field] = desired[field]
                changed = True
        desired_attrs = desired.get("attributes") or {}
        for attr_key in ("post.logout.redirect.uris", "backchannel.logout.url",
                         "backchannel.logout.session.required", "backchannel.logout.revoke.offline.tokens"):
            if attr_key in desired_attrs:
                attrs = dict(current.get("attributes") or {})
                if attrs.get(attr_key) != desired_attrs[attr_key]:
                    attrs[attr_key] = desired_attrs[attr_key]
                    current["attributes"] = attrs
                    changed = True
        if changed:
            _kc_admin_request(
                client, base_url, token, "PUT",
                f"/admin/realms/{realm}/clients/{current['id']}", current, expected=(204,),
            )
            updated.append(cid)
        # Reconcile missing declared client scopes on upgraded realms without stripping existing assignments.
        desired_opt = desired.get("optionalClientScopes") or []
        desired_def = desired.get("defaultClientScopes") or []
        if desired_opt or desired_def:
            realm_scopes = _kc_admin_request(client, base_url, token, "GET", f"/admin/realms/{realm}/client-scopes") or []
            scope_ids = {s.get("name"): s.get("id") for s in realm_scopes if isinstance(s, dict)}
            cur_opt = set(current.get("optionalClientScopes") or [])
            cur_def = set(current.get("defaultClientScopes") or [])
            scope_changed = False
            for scope_name in desired_opt:
                if scope_name not in cur_opt and scope_name not in cur_def and scope_ids.get(scope_name):
                    _kc_admin_request(
                        client, base_url, token, "PUT",
                        f"/admin/realms/{realm}/clients/{current['id']}/optional-client-scopes/{scope_ids[scope_name]}",
                        None, expected=(204,),
                    )
                    scope_changed = True
            for scope_name in desired_def:
                if scope_name not in cur_def and scope_ids.get(scope_name):
                    _kc_admin_request(
                        client, base_url, token, "PUT",
                        f"/admin/realms/{realm}/clients/{current['id']}/default-client-scopes/{scope_ids[scope_name]}",
                        None, expected=(204,),
                    )
                    scope_changed = True
            if scope_changed and cid not in updated:
                updated.append(cid)
    print(json.dumps({"realm": realm, "updated": updated}))


def _write_secret_file_atomic(dest_path, content):
    dest = Path(dest_path)
    if not dest.is_absolute() or ".." in dest.parts:
        raise Failure("password file path must be absolute without parent traversal")
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = dest.parent / f".secret-{secrets.token_hex(8)}"
    with tmp.open("x", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, dest)
    sync_directory(dest.parent)


def _generate_temp_password():
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_"
    return "".join(secrets.choice(alphabet) for _ in range(32))


def provision_admin_cmd(username, password_file, client_secret_file, realm_base_url=None, client_id="booeluo-realm-sync"):
    if not re.fullmatch(r"[a-zA-Z0-9._-]{3,64}", username):
        raise Failure("admin username must match ^[a-zA-Z0-9._-]{3,64}$")
    secret_val = protected_path(client_secret_file).read_text(encoding="utf-8").strip()
    if not secret_val:
        raise Failure("client secret file is empty")
    client, base_url, realm = _kc_client_context(realm_base_url)
    token = _realm_sync_token(client, base_url, realm, client_id, secret_val)
    query = parse.urlencode({"username": username, "exact": "true"})
    existing = _kc_admin_request(client, base_url, token, "GET", f"/admin/realms/{realm}/users?{query}") or []
    if existing:
        user = existing[0]
        attrs = user.get("attributes") or {}
        if attrs.get("booeluo_bootstrap_managed") != ["true"]:
            raise Failure("existing user with this username was not created by Booeluo bootstrap; refusing to adopt")
        user_id = user["id"]
        # Reconcile missing realm roles without resetting password, MFA, or enabled state.
        current_roles = _kc_admin_request(
            client, base_url, token, "GET",
            f"/admin/realms/{realm}/users/{user_id}/role-mappings/realm",
        ) or []
        have = {r.get("name") for r in current_roles if isinstance(r, dict)}
        missing = []
        for role_name in ("backend-admin", "platform-admin"):
            if role_name not in have:
                rep = _kc_admin_request(client, base_url, token, "GET", f"/admin/realms/{realm}/roles/{role_name}")
                if rep:
                    missing.append(rep)
        if missing:
            _kc_admin_request(
                client, base_url, token, "POST",
                f"/admin/realms/{realm}/users/{user_id}/role-mappings/realm",
                missing, expected=(204,),
            )
        print(json.dumps({"subject": user_id, "username": username, "created": False}))
        return
    temp_password = _generate_temp_password()
    _write_secret_file_atomic(password_file, temp_password + "\n")
    _kc_admin_request(client, base_url, token, "POST", f"/admin/realms/{realm}/users", {
        "username": username,
        "enabled": True,
        "emailVerified": False,
        "attributes": {"booeluo_bootstrap_managed": ["true"]},
        "requiredActions": ["UPDATE_PASSWORD"],
        "credentials": [{
            "type": "password",
            "value": temp_password,
            "temporary": True,
        }],
    }, expected=(201,))
    created = _kc_admin_request(client, base_url, token, "GET", f"/admin/realms/{realm}/users?{query}") or []
    if not created:
        raise Failure("created admin user could not be read back")
    user_id = created[0]["id"]
    role_reps = []
    for role_name in ("backend-admin", "platform-admin"):
        rep = _kc_admin_request(client, base_url, token, "GET", f"/admin/realms/{realm}/roles/{role_name}")
        if rep:
            role_reps.append(rep)
    if role_reps:
        _kc_admin_request(
            client, base_url, token, "POST",
            f"/admin/realms/{realm}/users/{user_id}/role-mappings/realm",
            role_reps, expected=(204,),
        )
    print(json.dumps({"subject": user_id, "username": username, "created": True}))


def revoke_user_sessions_cmd(subject, client_secret_file, disable=False, realm_base_url=None, client_id="booeluo-realm-sync"):
    if not re.fullmatch(r"[0-9a-fA-F-]{8,64}", subject):
        raise Failure("invalid user subject identifier")
    secret_val = protected_path(client_secret_file).read_text(encoding="utf-8").strip()
    if not secret_val:
        raise Failure("client secret file is empty")
    client, base_url, realm = _kc_client_context(realm_base_url)
    token = _realm_sync_token(client, base_url, realm, client_id, secret_val)
    if disable:
        _kc_admin_request(
            client, base_url, token, "PUT",
            f"/admin/realms/{realm}/users/{subject}",
            {"enabled": False}, expected=(204,),
        )
    _kc_admin_request(
        client, base_url, token, "POST",
        f"/admin/realms/{realm}/users/{subject}/logout",
        {}, expected=(204,),
    )
    print(json.dumps({"subject": subject, "disabled": bool(disable), "sessions_revoked": True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=["build", "up", "down", "restart", "status", "logs", "test", "unseal",
                 "install-quadlets", "uninstall-quadlets", "export-trust",
                 "reconcile-workloads", "sync-clients", "provision-admin", "revoke-user-sessions"],
    )
    parser.add_argument("--from", dest="source_dir", help="rendered Quadlet directory for install-quadlets")
    parser.add_argument("--output", dest="output_path", help="destination file for export-trust")
    parser.add_argument("--instance", help="Security instance name (defaults to SECURITY_INSTANCE or security)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON for status")
    parser.add_argument("--realm-file", help="rendered realm JSON file for sync-clients")
    parser.add_argument("--client-secret-file", help="client secret file for booeluo-realm-sync")
    parser.add_argument("--realm-base-url", help="optional Keycloak base URL override")
    parser.add_argument("--username", help="initial admin username for provision-admin")
    parser.add_argument("--password-file", help="output path (0600) for generated temporary password")
    parser.add_argument("--subject", help="Keycloak user subject UUID for revoke-user-sessions")
    parser.add_argument("--disable", action="store_true", help="disable user when revoking sessions")
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        load_config_file()
        instance = validate_instance(args.instance or os.getenv("SECURITY_INSTANCE", "security"))
        if args.action == "build":
            build_images()
            return 0
        if args.action == "test":
            run_tests()
            return 0
        if args.action == "export-trust":
            export_trust(args.output_path)
            return 0
        if args.action == "sync-clients":
            if not args.realm_file or not args.client_secret_file:
                raise Failure("sync-clients requires --realm-file and --client-secret-file")
            sync_clients_cmd(args.realm_file, args.client_secret_file, args.realm_base_url)
            return 0
        if args.action == "provision-admin":
            if not args.username or not args.password_file or not args.client_secret_file:
                raise Failure("provision-admin requires --username, --password-file, and --client-secret-file")
            provision_admin_cmd(args.username, args.password_file, args.client_secret_file, args.realm_base_url)
            return 0
        if args.action == "revoke-user-sessions":
            if not args.subject or not args.client_secret_file:
                raise Failure("revoke-user-sessions requires --subject and --client-secret-file")
            revoke_user_sessions_cmd(args.subject, args.client_secret_file, args.disable, args.realm_base_url)
            return 0
        if args.action == "reconcile-workloads":
            directory = data_root()
            with locked(directory):
                workloads = configured_workloads()
                state = read_record(directory, "instance.json")
                if not isinstance(state, dict) or state.get("bootstrap_complete") is not True:
                    raise Failure("OpenBao instance is not bootstrapped; run up first")
                if read_record(directory, "bootstrap-pending.json") is not None:
                    raise Failure("interrupted bootstrap; use operator recovery before reconciliation")
                vault = Vault()
                health = wait_for(vault.health, "OpenBao listener")
                if not health["initialized"]:
                    raise Failure("OpenBao instance is not initialized")
                shares = read_record(directory, "shares.json")
                verify_initialized_vault(directory, vault, state, shares, health)
                vault.reconcile_workloads(workloads)
                state["workloads_sha256"] = share_digest(workloads)
                state["workloads_canonical_sha256"] = canonical_workloads_digest(workloads)
                durable_json(directory, "instance.json", state)
                print("OpenBao: workload policies reconciled")
                return 0
        verify_rootless()
        if args.action == "install-quadlets":
            if not args.source_dir:
                raise Failure("install-quadlets requires --from <rendered-dir>")
            install_quadlets(instance, args.source_dir)
            return 0
        if args.action == "uninstall-quadlets":
            uninstall_quadlets(instance)
            return 0

        components = discover_units(instance)
        units = [unit for _, unit in components]
        if args.action == "logs":
            return show_logs(instance, components)
        if args.action == "status":
            return report_status(instance, components, as_json=args.json)

        directory = data_root()
        with locked(directory):
            if args.action in {"down", "restart"}:
                for unit in reversed(units):
                    run_capture("systemctl", "--user", "stop", unit)
            if args.action == "down":
                return 0
            if args.action in {"up", "restart"}:
                if not units:
                    raise Failure(f"no installed Quadlet units found for instance {instance}")
                # Start components independently so an outage in one does not prevent starting another.
                start_errors = []
                for _, unit in components:
                    proc = run_capture("systemctl", "--user", "start", "--no-block", unit)
                    if proc.returncode != 0:
                        start_errors.append(unit)
                if start_errors:
                    raise Failure(f"failed to start units: {', '.join(start_errors)}")
            if args.action == "unseal":
                ensure_vault(directory, Vault(), bootstrap=False, allow_reconcile=False)
                print("OpenBao: unsealed and instance verified")
                return 0
            by_name = dict(components)
            vault_error = None
            oidc_error = None
            if "openbao" in by_name:
                try:
                    ensure_vault(directory, Vault(), bootstrap=True)
                    print("OpenBao: unsealed and instance verified")
                except Failure as exc:
                    vault_error = exc
                    print(f"OpenBao: failed ({exc})", file=sys.stderr)
            if "keycloak" in by_name:
                try:
                    key_count = wait_for(oidc_ready, "Keycloak discovery")
                    print(f"Keycloak: discovery ready (jwks_rs256_keys={key_count})")
                except Failure as exc:
                    oidc_error = exc
                    print(f"Keycloak: failed ({exc})", file=sys.stderr)
            if vault_error or oidc_error:
                raise vault_error or oidc_error
            return 0
    except (Failure, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        message = str(exc) if isinstance(exc, Failure) else "check runtime paths, TLS and GPG configuration"
        print(f"Security lifecycle: {message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
