#!/usr/bin/env python3
"""Issue via step-ca or validate and activate an externally issued TLS pair."""
import argparse
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import subprocess
import sys
import tempfile

from securityctl import Failure, ROOT, protected_path, run, locked, validate_ca_bundle

DEPLOY = ROOT / "deploy/pki"
STEP_IMAGE = (DEPLOY / "step-ca.image").read_text().strip()
URI = re.compile(r"spiffe://[a-z0-9][a-z0-9.-]*/[A-Za-z0-9._~/-]+", re.ASCII)
DNS = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", re.ASCII)


def tmpfs(path, directory):
    path = protected_path(path, directory=directory)
    if path == ROOT or ROOT in path.parents:
        raise Failure("private material must be outside the Git working tree")
    if run("findmnt", "--target", str(path), "--noheadings", "--output", "FSTYPE").strip() != b"tmpfs":
        raise Failure("TLS private material and provisioning passwords must be on tmpfs")
    return path


def rootless():
    if os.geteuid() == 0 or any(os.getenv(key) for key in ("CONTAINER_HOST", "CONTAINER_CONNECTION")):
        raise Failure("local Rootless Podman is required")
    if run("podman", "info", "--format", "{{.Host.Security.Rootless}}").strip() != b"true":
        raise Failure("local Rootless Podman is required")


def step(args, *, mounts=(), network=None):
    if network and run("podman", "network", "inspect", "--format", "{{.Internal}}", network).strip() != b"true":
        raise Failure("step CLI requires the standalone internal CA network")
    options = ("--network", network or "none")
    cmd = ["podman", "run", "--rm", "--pull=never", *options,
           "--userns=keep-id:uid=1000,gid=1000", "--user=1000:1000",
           "--read-only", "--read-only-tmpfs=false", "--cap-drop=ALL",
           "--security-opt=no-new-privileges", "--ulimit=core=0:0",
           "--pids-limit=64", "--memory=192m", "--memory-swap=192m", "--cpus=1",
           "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777", "--entrypoint=step"]
    for host, target, access in mounts:
        if ":" in str(host) or "\n" in str(host):
            raise Failure("unsupported characters in a PKI bind mount path")
        cmd += ["--volume", f"{host}:{target}:{access},z"]
    return run(*cmd, STEP_IMAGE, *args)


def init_ca(state, passwords, max_ttl, client_ttl, server_ttl):
    if state == ROOT or ROOT in state.parents:
        raise Failure("CA state must be outside the Git working tree")
    state = protected_path(state, directory=True, create=True)
    passwords = tmpfs(passwords, True)
    values = {tmpfs(passwords / name, False).read_bytes().strip() for name in ("password", "client", "server")}
    if len(values) != 3 or any(len(value) < 20 for value in values):
        raise Failure("use three distinct CA and enrollment passwords of at least 20 characters")
    with locked(state):
        current = state / "ca"
        if current.exists():
            validated_state(current)
            return
        if any(entry.name != "lock" for entry in state.iterdir()):
            raise Failure("CA state is incomplete; inspect it rather than reinitializing it")
        stage = state / f".initializing-{secrets.token_hex(6)}"
        stage.mkdir(mode=0o700)
        step(["ca", "init", "--deployment-type=standalone", "--name=Booeluo Security",
              "--dns=localhost,security-ca", "--address=:9000", "--provisioner=security-client",
              "--password-file=/run/pw/password", "--provisioner-password-file=/run/pw/client"],
             mounts=[(stage, "/home/step", "rw"), (passwords, "/run/pw", "ro")])
        step(["ca", "provisioner", "add", "security-server", "--type=JWK", "--create",
              "--password-file=/run/pw/server", "--ca-config=/home/step/config/ca.json"],
             mounts=[(stage, "/home/step", "rw"), (passwords, "/run/pw", "ro")])
        conf = stage / "config/ca.json"
        config = json.loads(conf.read_text())
        for role in config["authority"]["provisioners"]:
            kind = role["name"].removeprefix("security-")
            role["claims"] = {
                "minTLSCertDuration": "1m",
                "maxTLSCertDuration": max_ttl,
                "defaultTLSCertDuration": client_ttl if kind == "client" else server_ttl,
            }
            profile = f"{kind}.tpl"
            role["options"] = {"x509": {"templateFile": f"/home/step/config/{profile}"}}
            shutil.copyfile(DEPLOY / profile, stage / "config" / profile)
        conf.write_text(json.dumps(config, indent=2) + "\n")
        conf.chmod(0o600)
        (stage / "db").mkdir(mode=0o700, exist_ok=True)
        for name in ("issuer", "offline"):
            (stage / name).mkdir(mode=0o700)
        (stage / "secrets/intermediate_ca_key").rename(stage / "issuer/intermediate_ca_key")
        (stage / "secrets/root_ca_key").rename(stage / "offline/root_ca_key")
        stage.rename(current)
        validated_state(current)


def validated_state(state):
    state = protected_path(state, directory=True)
    required = ("config/ca.json", "config/client.tpl", "config/server.tpl", "certs/root_ca.crt",
                "certs/intermediate_ca.crt", "issuer/intermediate_ca_key", "db")
    if not all((state / name).exists() and not (state / name).is_symlink() for name in required):
        raise Failure("existing CA state is incomplete; restore it rather than initializing another CA")
    encrypted = protected_path(state / "issuer/intermediate_ca_key").read_bytes()
    if b"BEGIN ENCRYPTED PRIVATE KEY" not in encrypted and b"Proc-Type: 4,ENCRYPTED" not in encrypted:
        raise Failure("step-ca intermediate key must be encrypted")
    return state


def check_name(kind, identity):
    if kind == "client":
        if not URI.fullmatch(identity):
            raise Failure("client identity must be an exact SPIFFE-format URI")
        return "URI", identity
    try:
        return "IP Address", str(ipaddress.ip_address(identity))
    except ValueError:
        if not DNS.fullmatch(identity):
            raise Failure("server identity must be an exact DNS name or IP")
        return "DNS", identity


def matches_san(cert, name, value):
    result = run("openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName").decode()
    actual = {field.strip() for field in ",".join(result.splitlines()[1:]).split(",") if field.strip()}
    if name in ("IP Address", "DNS"):
        if not actual or not all(field.startswith(("DNS:", "IP Address:")) for field in actual):
            return False
        if any(field.startswith("DNS:") and "*" in field for field in actual):
            return False
        if name == "IP Address":
            addresses = [field.split(":", 1)[1] for field in actual if field.startswith("IP Address:")]
            return any(ipaddress.ip_address(address) == ipaddress.ip_address(value) for address in addresses)
        return any(field.lower() == f"dns:{value.lower()}" for field in actual)
    return actual == {f"URI:{value}"}


def validate(folder, kind, identity, *, minimum=0, spiffe=False):
    folder = tmpfs(folder, True)
    cert = protected_path(folder / f"{kind}.crt")
    key = tmpfs(folder / f"{kind}.key", False)
    ca = protected_path(folder / "ca.crt")
    name, value = check_name(kind, identity)
    if not matches_san(cert, name, value):
        raise Failure("certificate SAN does not match the configured identity")
    output = run("openssl", "x509", "-in", str(cert), "-noout", "-ext", "extendedKeyUsage").decode()
    expected = "TLS Web Client Authentication" if kind == "client" else "TLS Web Server Authentication"
    usages = {item.strip() for item in ",".join(output.splitlines()[1:]).split(",")}
    allowed = {expected}
    if spiffe and kind == "client":
        allowed.add("TLS Web Server Authentication")
    if expected not in usages or not usages <= allowed:
        raise Failure("certificate does not have the expected TLS usage")
    run("openssl", "verify", "-x509_strict", "-no-CApath", "-no-CAstore",
        "-purpose", f"ssl{kind}", "-CAfile", str(ca),
        "-untrusted", str(cert), str(cert))
    run("openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(minimum))
    if run("openssl", "x509", "-in", str(cert), "-noout", "-pubkey") != run(
            "openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout"):
        raise Failure("certificate and private key do not match")


@contextmanager
def generation(destination):
    destination = tmpfs(destination, True)
    with locked(destination):
        candidate = Path(tempfile.mkdtemp(prefix="generation-", dir=destination))
        try:
            yield candidate
        finally:
            current = destination / "current"
            if not current.is_symlink() or os.readlink(current) != candidate.name:
                shutil.rmtree(candidate)


def publish(destination, candidate):
    pointer = destination / (".current-" + secrets.token_hex(6))
    pointer.symlink_to(candidate.name, target_is_directory=True)
    os.replace(pointer, destination / "current")


def activate(source, destination, kind, identity, *, spiffe=False):
    validate(source, kind, identity, spiffe=spiffe)
    with generation(destination) as candidate:
        for name in ("ca.crt", f"{kind}.crt", f"{kind}.key"):
            shutil.copyfile(source / name, candidate / name)
            (candidate / name).chmod(0o600)
        validate(candidate, kind, identity, spiffe=spiffe)
        publish(destination, candidate)


def issue(state, dest, kind, identity, password, network):
    check_name(kind, identity)
    state = validated_state(state)
    password = tmpfs(password, False)
    with generation(dest) as candidate:
        shutil.copyfile(state / "certs/root_ca.crt", candidate / "ca.crt")
        (candidate / "ca.crt").chmod(0o600)
        step(["ca", "certificate", identity, f"/run/out/{kind}.crt", f"/run/out/{kind}.key",
              "--san", identity, "--ca-url=https://security-ca:9000", "--root=/run/out/ca.crt",
              f"--provisioner=security-{kind}", "--provisioner-password-file=/run/pw"],
             mounts=[(candidate, "/run/out", "rw"), (password, "/run/pw", "ro")], network=network)
        for path in candidate.iterdir():
            path.chmod(0o600)
        validate(candidate, kind, identity)
        publish(dest, candidate)


def current_generation(destination):
    path = tmpfs(destination, True) / "current"
    target = os.readlink(path)
    if not re.fullmatch(r"generation-[a-zA-Z0-9_-]+", target):
        raise Failure("invalid certificate generation pointer")
    return path.parent / target


def reload_openbao(destination, container="systemd-security-openbao"):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", container):
        raise Failure("invalid OpenBao container name")
    marker = destination / ".openbao-reload"
    with locked(destination):
        generation_name = current_generation(destination).name
        try:
            if protected_path(marker).read_text() == generation_name:
                return
        except FileNotFoundError:
            pass
        run("podman", "kill", "--signal=HUP", container)
        with tempfile.NamedTemporaryFile(mode="w", dir=destination, delete=False) as temp:
            temp.write(generation_name)
            temp.flush()
            os.replace(temp.name, marker)


def renew_identity(record, network):
    destination = Path(record["directory"])
    kind, identity = record["kind"], record["identity"]
    container = record.get("openbao_container", "systemd-security-openbao")
    if kind not in {"client", "server"}:
        raise Failure("invalid renewal identity kind")
    previous = current_generation(destination)
    validate(previous, kind, identity)
    seconds = record.get("renew_before_seconds", 1200)
    if type(seconds) is not int or not 60 <= seconds <= 86400:
        raise Failure("invalid renewal threshold")
    try:
        run("openssl", "x509", "-in", str(previous / f"{kind}.crt"), "-noout", "-checkend", str(seconds))
    except Failure:
        pass
    else:
        if kind == "server" and record.get("reload_openbao"):
            # Retry a failed signal even when the new leaf is already on disk.
            reload_openbao(destination, container)
        return
    if kind == "server":
        issue(Path(record["ca_state"]), destination, kind, identity,
              Path(record["server_provisioner_password"]), network)
        if record.get("reload_openbao"):
            reload_openbao(destination, container)
        return
    with generation(destination) as candidate:
        if current_generation(destination) != previous:
            return
        shutil.copyfile(previous / "ca.crt", candidate / "ca.crt")
        (candidate / "ca.crt").chmod(0o600)
        step(["ca", "rekey", f"/run/previous/{kind}.crt", f"/run/previous/{kind}.key",
              f"--out-cert=/run/out/{kind}.crt", f"--out-key=/run/out/{kind}.key",
              "--root=/run/out/ca.crt", "--ca-url=https://security-ca:9000"],
             mounts=[(previous, "/run/previous", "ro"), (candidate, "/run/out", "rw")], network=network)
        for path in candidate.iterdir():
            path.chmod(0o600)
        validate(candidate, kind, identity)
        publish(destination, candidate)


def renew(config_path):
    config = json.loads(protected_path(config_path).read_text())
    network = config.get("network", "systemd-security-ca")
    records = config["identities"]
    if not isinstance(records, list) or not records:
        raise Failure("invalid renewal configuration")
    errors = []
    for index, record in enumerate(records, 1):
        try:
            renew_identity(record, network)
        except (Failure, KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired):
            errors.append(str(index))
    if errors:
        raise Failure(f"renewal failed for entries {', '.join(errors)}; check issuer reachability and protected files")

def build_truststore(ca_bundle, destination, password_file):
    bundle_path = protected_path(ca_bundle)
    pem = bundle_path.read_text(encoding="utf-8")
    validate_ca_bundle(pem)
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    pw_path = tmpfs(password_file, False)
    pw_raw = pw_path.read_text(encoding="utf-8")
    pw_val = pw_raw.rstrip("\r\n")
    if len(pw_val) < 16 or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in pw_val):
        raise Failure("truststore password file must contain >= 16 printable non-whitespace characters")
    dest = Path(destination)
    if dest.is_symlink() or dest.is_dir():
        raise Failure("truststore destination must be a file path on tmpfs")
    parent = tmpfs(dest.parent, True)
    with locked(parent):
        with tempfile.TemporaryDirectory(prefix=".truststore-", dir=parent) as stage_raw:
            stage = Path(stage_raw)
            os.chmod(stage, 0o700)
            out_store = stage / "truststore.p12"
            for idx, block in enumerate(blocks, 1):
                cert_file = stage / f"ca-{idx}.crt"
                cert_file.write_text(block + "\n", encoding="utf-8")
                cert_file.chmod(0o600)
                run(
                    "keytool", "-importcert", "-noprompt", "-trustcacerts",
                    "-alias", f"ca-{idx}", "-file", str(cert_file),
                    "-keystore", str(out_store), "-storetype", "PKCS12",
                    "-storepass:file", str(pw_path),
                )
            out_store.chmod(0o600)
            os.replace(out_store, dest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    init = sub.add_parser("init")
    init.add_argument("--state", type=Path, required=True)
    init.add_argument("--passwords", type=Path, required=True)
    init.add_argument("--max-ttl", default="24h")
    init.add_argument("--client-ttl", default="1h")
    init.add_argument("--server-ttl", default="12h")
    for action in ("validate", "activate", "issue"):
        task = sub.add_parser(action)
        task.add_argument("--kind", required=True, choices=("client", "server"))
        task.add_argument("--identity", required=True)
        if action != "issue":
            task.add_argument("--source", type=Path, required=True)
            task.add_argument("--spiffe", action="store_true", help="accept dual-use client SVID EKU")
        if action != "validate":
            task.add_argument("--destination", type=Path, required=True)
        if action == "issue":
            task.add_argument("--state", type=Path, required=True)
            task.add_argument("--password", type=Path, required=True)
            task.add_argument("--network", default="systemd-security-ca")
    reload_task = sub.add_parser("reload-openbao")
    reload_task.add_argument("--destination", type=Path, required=True)
    reload_task.add_argument("--identity", required=True)
    reload_task.add_argument("--container", default="systemd-security-openbao")
    rotation = sub.add_parser("renew")
    rotation.add_argument("--config", type=Path, required=True)
    truststore = sub.add_parser("build-truststore")
    truststore.add_argument("--ca-bundle", type=Path, required=True)
    truststore.add_argument("--destination", type=Path, required=True)
    truststore.add_argument("--password-file", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        if args.action in {"init", "issue", "renew", "reload-openbao"}:
            rootless()
        if args.action == "init":
            init_ca(args.state, args.passwords, args.max_ttl, args.client_ttl, args.server_ttl)
        elif args.action == "issue":
            issue(args.state, args.destination, args.kind, args.identity, args.password, args.network)
        elif args.action == "activate":
            activate(args.source, args.destination, args.kind, args.identity, spiffe=args.spiffe)
        elif args.action == "validate":
            validate(args.source, args.kind, args.identity, spiffe=args.spiffe)
        elif args.action == "reload-openbao":
            validate(current_generation(args.destination), "server", args.identity)
            reload_openbao(args.destination, args.container)
        elif args.action == "build-truststore":
            build_truststore(args.ca_bundle, args.destination, args.password_file)
        else:
            renew(args.config)
    except (Failure, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"Security PKI: {exc if isinstance(exc, Failure) else 'check protected paths and configuration'}",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
