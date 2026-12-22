#!/usr/bin/env python3
"""Local Security lifecycle for already installed rootless Quadlets."""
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
import time
from urllib import error, parse, request

ROOT = Path(__file__).resolve().parents[1]
UNITS = ("security-openbao.service", "security-keycloak.service", "security-db.service")
HEALTH = "/v1/sys/health"


class Failure(RuntimeError):
    pass


def run(*argv, data=None):
    operation = argv[0]
    if shutil.which("rtk"):
        argv = ("rtk", "proxy", *argv)
    proc = subprocess.run(argv, input=data, capture_output=True, timeout=90, check=False)
    if proc.returncode:
        raise Failure(f"{operation} command failed")
    return proc.stdout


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
        self.home = protected_path(os.environ["SECURITY_GPG_HOME"], directory=True)
        if run("findmnt", "--target", str(self.home), "--noheadings", "--output", "FSTYPE").strip() != b"tmpfs":
            raise Failure("the GPG home must be on tmpfs")
        self.public = protected_path(os.environ["SECURITY_GPG_PUBLIC_KEY"]).read_bytes()
        fingerprint = os.environ["SECURITY_GPG_FINGERPRINT"].upper()
        if not re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", fingerprint):
            raise Failure("configure an exact GPG recipient fingerprint")
        self.fingerprint = fingerprint

    def command(self, *args, data):
        return run("gpg", "--homedir", str(self.home), "--batch", "--no-tty",
                   "--pinentry-mode", "error", *args, data=data)

    def preflight(self):
        # Verify the configured binary public key, not merely another key already in the keyring.
        listing = self.command("--with-colons", "--show-keys", data=self.public).decode().splitlines()
        fingerprints = [line.split(":")[9] for line in listing if line.startswith("fpr:")]
        if not fingerprints or fingerprints[0] != self.fingerprint or sum(
                line.startswith("pub:") for line in listing) != 1:
            raise Failure("export does not match the configured GPG recipient")
        canary = secrets.token_bytes(32)
        encrypted = self.command("--trust-model", "always", "--recipient", self.fingerprint,
                                 "--encrypt", data=canary)
        if self.command("--decrypt", data=encrypted) != canary:
            raise Failure("GPG cannot retrieve the unattended decryption key")
        return base64.b64encode(self.public).decode()

    def decrypt(self, ciphertext):
        plaintext = self.command("--decrypt", data=base64.b64decode(ciphertext, validate=True))
        return plaintext.decode("ascii").strip()


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_https(origin):
    target = parse.urlsplit(origin)
    if (target.scheme != "https" or target.hostname not in {"localhost", "127.0.0.1", "::1"}
            or target.username or target.password or target.query or target.fragment):
        raise Failure("configure a loopback HTTPS URL")
    return origin.rstrip("/")


class Vault:
    def __init__(self):
        self.origin = local_https(os.getenv("SECURITY_VAULT_URL", "https://127.0.0.1:18200"))
        if parse.urlsplit(self.origin).path:
            raise Failure("OpenBao URL must not include a path")
        ca = protected_path(os.environ["SECURITY_VAULT_CA"])
        self.cert = protected_path(os.environ["SECURITY_VAULT_OPERATOR_CERT"])
        key = protected_path(os.environ["SECURITY_VAULT_OPERATOR_KEY"])
        context = ssl.create_default_context(cafile=str(ca))
        context.load_cert_chain(self.cert, key)
        self.http = request.build_opener(request.ProxyHandler({}), request.HTTPSHandler(context=context), NoRedirect())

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
                "policy": f'path "kv/data/{name}" {{ capabilities = ["read"] }}\n'
                          'path "auth/token/renew-self" { capabilities = ["update"] }\n'
                          'path "auth/token/revoke-self" { capabilities = ["update"] }',
            }, root, (204,))
            self.api(f"/v1/auth/cert/certs/{name}", {
                "certificate": certificate, "allowed_uri_sans": [workload["uri_san"]],
                "token_policies": [f"workload-{name}"], "token_no_default_policy": True,
                "token_ttl": workload["token_ttl"], "token_max_ttl": workload["token_max_ttl"],
                "token_explicit_max_ttl": workload["token_max_ttl"],
            }, root, (204,))
        operator_policy = (ROOT / "deploy/openbao/policies/operator.hcl").read_text()
        for workload, _ in workloads:
            name = workload["name"]
            operator_policy += f'\npath "kv/data/{name}" {{ capabilities = ["create", "update"] }}\n'
            operator_policy += f'path "kv/metadata/{name}" {{ capabilities = ["read"] }}\n'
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
    for item in records:
        if not isinstance(item, dict) or not {"name", "uri_san", "ca_file"} <= set(item) <= {
                "name", "uri_san", "ca_file", "token_ttl", "token_max_ttl"}:
            raise Failure("invalid workload record")
        name, identity = item["name"], item["uri_san"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name) or name in names:
            raise Failure("invalid or duplicate workload role")
        if (not isinstance(identity, str) or identity in identities or not re.fullmatch(
                r"spiffe://[a-z0-9][a-z0-9.-]*/[A-Za-z0-9._~/-]+", identity)):
            raise Failure("workload role requires a unique, exact URI SAN")
        ttl, maximum = item.get("token_ttl", 900), item.get("token_max_ttl", 1800)
        if type(ttl) is not int or type(maximum) is not int or not 1 <= ttl <= maximum <= 3600:
            raise Failure("workload token TTL must be bounded to at most one hour")
        ca = protected_path(item["ca_file"])
        pem = ca.read_text()
        if "PRIVATE KEY" in pem or "-----BEGIN CERTIFICATE-----" not in pem:
            raise Failure("workload trust file must contain certificates only")
        run("openssl", "x509", "-in", str(ca), "-noout", "-checkend", "0")
        constraints = run("openssl", "x509", "-in", str(ca), "-noout", "-ext", "basicConstraints")
        if b"CA:TRUE" not in constraints:
            raise Failure("workload trust file must start with a CA certificate")
        names.add(name)
        identities.add(identity)
        workloads.append((item | {"token_ttl": ttl, "token_max_ttl": maximum}, pem))
    return workloads


def ensure_vault(directory, vault, bootstrap):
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
        if state.get("workloads_sha256", share_digest([])) != share_digest(workloads):
            raise Failure("workload roles changed; reconcile the initialized instance before starting")
        if state.get("shares_sha256") != share_digest(shares):
            raise Failure("encrypted shares differ from the bootstrap record; use operator recovery")
        if health["sealed"]:
            unseal(vault, GPG(), shares)
            health = wait_for(lambda: vault.api(HEALTH), "OpenBao active node")
        if health["sealed"] or health.get("cluster_id") != state.get("cluster_id") or not state.get("cluster_id"):
            raise Failure("OpenBao cluster does not match local state; use operator recovery")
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
    durable_json(directory, "instance.json", {"cluster_id": health["cluster_id"],
                 "shares_sha256": share_digest(ciphertexts), "workloads_sha256": share_digest(workloads),
                 "bootstrap_complete": True})
    (directory / "bootstrap-pending.json").unlink()
    sync_directory(directory)


def wait_for(probe, label):
    deadline = time.monotonic() + 60
    while True:
        try:
            return probe()
        except (OSError, Failure, ValueError):
            if time.monotonic() >= deadline:
                raise Failure(f"{label} did not become ready") from None
            time.sleep(1)


def oidc_ready():
    issuer = local_https(os.getenv("SECURITY_OIDC_ISSUER", "https://localhost:18443/realms/booeluo"))
    ca = protected_path(os.environ["SECURITY_OIDC_CA"])
    context = ssl.create_default_context(cafile=str(ca))
    client = request.build_opener(request.ProxyHandler({}), request.HTTPSHandler(context=context), NoRedirect())
    with client.open(issuer + "/.well-known/openid-configuration", timeout=5) as response:
        if json.loads(response.read(65537)).get("issuer") != issuer:
            raise Failure("Keycloak discovery issuer mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["up", "down", "restart", "status", "unseal"])
    action = parser.parse_args().action
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        if os.geteuid() == 0 or any(os.getenv(key) for key in ("CONTAINER_HOST", "CONTAINER_CONNECTION")):
            raise Failure("Security requires local Rootless Podman")
        if run("podman", "info", "--format", "{{.Host.Security.Rootless}}").strip() != b"true":
            raise Failure("Security requires local Rootless Podman")
        directory = data_root()
        with locked(directory):
            if action in {"down", "restart"}:
                run("systemctl", "--user", "stop", *UNITS)
            if action == "down":
                return 0
            if action == "status":
                healthy = True
                try:
                    health = Vault().health()
                    print(f"OpenBao: initialized={health['initialized']} sealed={health['sealed']}")
                    healthy = health["initialized"] and not health["sealed"]
                except (Failure, OSError, ValueError, KeyError):
                    print("OpenBao: unavailable")
                    healthy = False
                try:
                    oidc_ready()
                    print("Keycloak: discovery ready")
                except (Failure, OSError, ValueError, KeyError):
                    print("Keycloak: discovery unavailable")
                    healthy = False
                return 0 if healthy else 1
            if action in {"up", "restart"}:
                run("systemctl", "--user", "start", *UNITS)
            ensure_vault(directory, Vault(), bootstrap=action != "unseal")
            print("OpenBao: unsealed and instance verified")
            if action != "unseal":
                wait_for(oidc_ready, "Keycloak discovery")
                print("Keycloak: discovery ready")
            return 0
    except (Failure, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        message = str(exc) if isinstance(exc, Failure) else "check runtime paths, TLS and GPG configuration"
        print(f"Security lifecycle: {message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
