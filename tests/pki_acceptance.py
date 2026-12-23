#!/usr/bin/env python3
"""Live standalone and external certificate-provider acceptance."""
import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import socket
import sys
import tempfile

from acceptance import HTTP, Stack, check, command, create_ca, leaf, podman, port, tls_context, wait, write

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pki
from securityctl import Failure, Vault, configured_workloads, validate_ca_bundle
from unittest.mock import patch

ACTOR = "spiffe://security.example.internal/workload/worker"
OTHER = "spiffe://security.example.internal/workload/other"


def rejected(action):
    try:
        action()
    except (Failure, ssl.SSLError, OSError, RuntimeError, http.client.HTTPException):
        return
    raise AssertionError("invalid material was accepted")


def private(directory, name):
    path = directory / name
    path.mkdir(mode=0o700)
    return path


def expire_leaf(path, ca):
    """Reissue the fixture CSR with its original TLS extensions and past dates."""
    cert = path.with_suffix(".crt")
    root = ca.with_suffix(".crt")
    with tempfile.TemporaryDirectory(prefix="expired-issuer-", dir=path.parent) as state:
        directory = Path(state)
        write(directory / "index", "")
        write(directory / "serial", secrets.token_hex(16) + "\n")
        config = directory / "ca.cnf"
        write(config, f"""[ca]
default_ca = fixture
[fixture]
database = {directory / 'index'}
serial = {directory / 'serial'}
new_certs_dir = {directory}
default_md = sha256
policy = fixture_subject
[fixture_subject]
commonName = supplied
""")
        command("openssl", "ca", "-batch", "-notext", "-config", str(config),
                "-cert", str(root), "-keyfile", str(ca.with_suffix(".key")),
                "-in", str(path.with_suffix(".csr")), "-extfile", str(path.with_suffix(".ext")),
                "-startdate", "20200101000000Z", "-enddate", "20200102000000Z", "-out", str(cert))
        cert.chmod(0o600)
    # Validate the signature/chain separately so the negative case cannot pass
    # simply because the fixture was signed by the wrong CA.
    command("openssl", "verify", "-no_check_time", "-CAfile", str(root), str(cert))
    try:
        command("openssl", "verify", "-CAfile", str(root), str(cert))
    except RuntimeError as error:
        if "certificate has expired" not in str(error):
            raise
    else:
        raise AssertionError("expired fixture unexpectedly passed OpenSSL verification")


def openbao(stack, vault, listener_ca, server_port, instance="vault"):
    state = private(stack.directory, instance + "-data")
    url = f"https://127.0.0.1:{server_port}"
    shutil.copyfile(listener_ca, vault / "transport-ca.crt")
    config = (pki.ROOT / "deploy/openbao/bao-pki.hcl").read_text().replace("https://127.0.0.1:18200", url)
    write(vault / "bao.hcl", config)
    stack.entry_args = {"openbao": ["server", "-config=/run/security/bao.hcl"]}
    name = stack.start("openbao", stack.network(instance), "--entrypoint", "/usr/bin/bao",
                       "--volume", f"{vault}:/run/security:ro,Z",
                       "--volume", f"{state}:/bao/state:rw,Z", publish=f"{server_port}:8200",
                       instance=instance)
    return name, url


def init_openbao(client):
    wait(lambda: client.json("/v1/sys/health", 501))
    result = client.json("/v1/sys/init", data={"secret_shares": 1, "secret_threshold": 1})
    client.json("/v1/sys/unseal", data={"key": result["keys_base64"][0]})
    wait(lambda: client.json("/v1/sys/health"))
    return result["root_token"]


def operator_setup(url, trust, operator, root, workloads):
    with patch.dict(os.environ, {
        "SECURITY_VAULT_URL": url, "SECURITY_VAULT_CA": str(trust),
        "SECURITY_VAULT_OPERATOR_CERT": str(operator / "client.crt"),
        "SECURITY_VAULT_OPERATOR_KEY": str(operator / "client.key"),
        "SECURITY_VAULT_WORKLOADS": str(workloads),
    }):
        Vault().configure_operator(root, configured_workloads())


def http_client(url, ca, directory):
    return HTTP(url, tls_context(ca, directory / "client"))


def standalone_auth(stack, root, vault, worker, other, operator, passwords, ca_state, network):
    name, url = openbao(stack, vault, root, port())
    op = http_client(url, root, operator)
    root_token = init_openbao(op)
    config = stack.directory / "workloads.json"
    write(config, json.dumps({"workloads": [
        {"name": "worker", "uri_san": ACTOR, "ca_file": str(root), "token_ttl": 2,
         "token_max_ttl": 30},
        {"name": "other", "uri_san": OTHER, "ca_file": str(root)},
    ]}))
    operator_setup(url, root, operator, root_token, config)

    def login(client, role, status=200):
        data = client.json("/v1/auth/cert/login", status, data={"name": role})
        if status == 200:
            return data["auth"]["client_token"]

    operator_token = login(op, "security-operator")
    op.json("/v1/kv/data/worker", data={"data": {"value": "synthetic"}}, token=operator_token)
    op.json("/v1/kv/data/other", data={"data": {"value": "synthetic"}}, token=operator_token)
    op.json("/v1/sys/mounts", 403, token=root_token)
    first = http_client(url, root, pki.current_generation(worker))
    second = http_client(url, root, pki.current_generation(other))
    worker_token = login(first, "worker")
    second_token = login(second, "other")
    first.json("/v1/kv/data/worker", token=worker_token)
    second.json("/v1/kv/data/other", token=second_token)
    first.json("/v1/kv/data/other", 403, token=worker_token)
    second.json("/v1/kv/data/worker", 403, token=second_token)
    login(first, "other", (400, 403))
    login(second, "worker", (400, 403))
    wrong_ca = create_ca(stack.directory, "tenant-untrusted")
    impostor = private(stack.directory, "impostor")
    leaf(impostor / "client", "impostor", wrong_ca, "clientAuth", f"URI:{ACTOR}")
    rejected(lambda: login(http_client(url, root, impostor), "worker"))
    rejected(lambda: HTTP(url, tls_context(root)).json("/v1/sys/health"))
    rejected(lambda: login(HTTP(url, tls_context(root, pki.current_generation(vault) / "server")), "worker"))
    check(True, "Live OpenBao separates exact SAN roles, issuer trust, mTLS usages and secrets")

    config = stack.directory / "live-renew.json"
    write(config, json.dumps({"network": network, "identities": [
        {"directory": str(worker), "kind": "client", "identity": ACTOR, "renew_before_seconds": 7300},
    ]}))
    pki.renew(config)
    fresh = http_client(url, root, pki.current_generation(worker))
    fresh.json("/v1/kv/data/worker", token=login(fresh, "worker"))
    wait(lambda: first.json("/v1/kv/data/worker", 403, token=worker_token))
    fresh.json("/v1/kv/data/worker", token=login(fresh, "worker"))
    second.json("/v1/auth/token/renew-self", data={}, token=second_token)
    second.json("/v1/auth/token/revoke-self", 204, data={}, token=second_token)
    second.json("/v1/kv/data/other", 403, token=second_token)
    check(True, "Rotated workload logs in; old token expires; renewal and revocation work")
    return name


def external_reload(stack, external, active, external_ca):
    root = external_ca.with_suffix(".crt")
    operator = private(stack.directory, "ext-operator")
    leaf(operator / "client", "operator", external_ca, "clientAuth", f"URI:{OTHER}")
    worker = private(stack.directory, "ext-worker")
    leaf(worker / "client", "worker", external_ca, "clientAuth", f"URI:{ACTOR}")
    name, url = openbao(stack, active, root, port(), "external-vault")
    op = http_client(url, root, operator)
    root_token = init_openbao(op)
    config = stack.directory / "ext-workloads.json"
    write(config, json.dumps({"workloads": [
        {"name": "external", "uri_san": ACTOR, "ca_file": str(root)},
    ]}))
    operator_setup(url, root, operator, root_token, config)
    operator_token = op.json("/v1/auth/cert/login", data={"name": "security-operator"})["auth"]["client_token"]
    op.json("/v1/kv/data/external", data={"data": {"value": "external-issuer"}}, token=operator_token)

    def peer():
        context = tls_context(root, operator / "client")
        with socket.create_connection(("127.0.0.1", int(url.rsplit(":", 1)[1])), timeout=4) as conn:
            with context.wrap_socket(conn, server_hostname="127.0.0.1") as tls:
                return tls.getpeercert(binary_form=True)

    old = peer()
    leaf(external / "server", "vault", external_ca, "serverAuth", "IP:127.0.0.1")
    pki.activate(external, active, "server", "127.0.0.1")
    podman("kill", "--signal=HUP", name)

    def changed():
        assert peer() != old
        op.json("/v1/sys/health")

    wait(changed)
    client = http_client(url, root, worker)
    token = client.json("/v1/auth/cert/login", data={"name": "external"})["auth"]["client_token"]
    secret = client.json("/v1/kv/data/external", token=token)["data"]["data"]
    check(secret["value"] == "external-issuer",
          "External-only OpenBao presents the rotated leaf and accepts workload cert login")


def ca_rotation_overlap(stack):
    ca_old = create_ca(stack.directory, "overlap-old-ca")
    ca_new = create_ca(stack.directory, "overlap-new-ca")
    overlap_pem = ca_old.with_suffix(".crt").read_text() + ca_new.with_suffix(".crt").read_text()
    overlap_ca = stack.directory / "overlap-ca.crt"
    write(overlap_ca, overlap_pem)
    validate_ca_bundle(overlap_pem)
    rejected(lambda: validate_ca_bundle(overlap_pem + ca_old.with_suffix(".key").read_text()))

    vault = private(stack.directory, "overlap-vault")
    server_src = private(stack.directory, "overlap-server-src")
    leaf(server_src / "server", "vault", ca_old, "serverAuth", "IP:127.0.0.1")
    shutil.copyfile(overlap_ca, server_src / "ca.crt")
    (server_src / "ca.crt").chmod(0o600)
    pki.activate(server_src, vault, "server", "127.0.0.1")

    operator = private(stack.directory, "overlap-operator")
    leaf(operator / "client", "operator", ca_new, "clientAuth", f"URI:{OTHER}")
    worker_old = private(stack.directory, "overlap-worker-old")
    leaf(worker_old / "client", "worker-old", ca_old, "clientAuth", f"URI:{ACTOR}")
    worker_new = private(stack.directory, "overlap-worker-new")
    leaf(worker_new / "client", "worker-new", ca_new, "clientAuth", f"URI:{ACTOR}")
    rejected(lambda: validate_ca_bundle((worker_old / "client.crt").read_text()))

    name, url = openbao(stack, vault, overlap_ca, port(), "overlap-vault")
    op = http_client(url, overlap_ca, operator)
    wait(lambda: op.json("/v1/sys/health", 501))
    init = op.json("/v1/sys/init", data={"secret_shares": 1, "secret_threshold": 1})
    unseal_key, root_token = init["keys_base64"][0], init["root_token"]
    op.json("/v1/sys/unseal", data={"key": unseal_key})
    wait(lambda: op.json("/v1/sys/health"))

    config = stack.directory / "overlap-workloads.json"
    write(config, json.dumps({"workloads": [
        {"name": "overlap-worker", "uri_san": ACTOR, "ca_file": str(overlap_ca)},
    ]}))
    operator_setup(url, overlap_ca, operator, root_token, config)
    op_tok = op.json("/v1/auth/cert/login", data={"name": "security-operator"})["auth"]["client_token"]
    op.json("/v1/kv/data/overlap-worker", data={"data": {"value": "overlap-secret"}}, token=op_tok)

    for label, client_dir in (("old-ca", worker_old), ("new-ca", worker_new)):
        client = http_client(url, overlap_ca, client_dir)
        tok = client.json("/v1/auth/cert/login", data={"name": "overlap-worker"})["auth"]["client_token"]
        data = client.json("/v1/kv/data/overlap-worker", token=tok)["data"]["data"]
        assert data["value"] == "overlap-secret", f"overlap failed for {label}"
    check(True, "CA rotation trust overlap accepts fresh mTLS handshakes from both old and new issuers")

    # Retire old CA: switch server leaf and OpenBao transport trust to ca_new only, restart and unseal.
    new_root = ca_new.with_suffix(".crt")
    leaf(server_src / "server", "vault", ca_new, "serverAuth", "IP:127.0.0.1")
    shutil.copyfile(new_root, server_src / "ca.crt")
    (server_src / "ca.crt").chmod(0o600)
    pki.activate(server_src, vault, "server", "127.0.0.1")
    shutil.copyfile(new_root, vault / "transport-ca.crt")
    (vault / "transport-ca.crt").chmod(0o600)
    stack.stop(name)
    podman("start", name)
    op_new = http_client(url, new_root, operator)
    wait(lambda: op_new.json("/v1/sys/health", 503))
    op_new.json("/v1/sys/unseal", data={"key": unseal_key})
    wait(lambda: op_new.json("/v1/sys/health"))

    new_client = http_client(url, new_root, worker_new)
    new_tok = new_client.json("/v1/auth/cert/login", data={"name": "overlap-worker"})["auth"]["client_token"]
    assert new_client.json("/v1/kv/data/overlap-worker", token=new_tok)["data"]["data"]["value"] == "overlap-secret"
    rejected(lambda: http_client(url, new_root, worker_old).json("/v1/auth/cert/login", data={"name": "overlap-worker"}))
    # Live TLS handshake rejects expired client certificate from the trusted CA
    expired_worker = private(stack.directory, "overlap-worker-expired")
    leaf(expired_worker / "client", "worker-expired", ca_new, "clientAuth", f"URI:{ACTOR}")
    expire_leaf(expired_worker / "client", ca_new)
    rejected(lambda: http_client(url, new_root, expired_worker).json("/v1/auth/cert/login", data={"name": "overlap-worker"}))
    check(True, "Retiring old CA rejects old-CA certificates and live mTLS rejects expired client certificates")



def generated_units(directory, active, ca_state, passwords, ca_image, keycloak_image):
    auth = private(directory, "quadlet-auth")
    db = private(directory, "quadlet-db")
    write(active / "bao-pki.hcl", (pki.ROOT / "deploy/openbao/bao-pki.hcl").read_text())
    socket_dir = private(directory, "spire-socket")
    sio = socket_dir / "api.sock"
    shared = private(directory, "spiffe-output")
    script = pki.ROOT / "scripts/render-quadlets.py"
    ca_only = private(directory, "quadlet-initial-ca")
    command(sys.executable, "-B", str(script), "--output", str(ca_only), "--pki-mode", "standalone",
            "--ca-only", "--ca-state", str(ca_state), "--ca-password-dir", str(passwords), "--ca-image", ca_image)
    command("env", f"QUADLET_UNIT_DIRS={ca_only}", "systemd-analyze", "--user", "--generators=true",
            "verify", "security-step-ca.service")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(sio))
        for mode in ("external-file", "standalone", "external-spiffe"):
            output = private(directory, "quadlet-" + mode)
            options = []
            services = ["security-db.service", "security-keycloak.service", "security-openbao.service"]
            if mode == "standalone":
                options += ["--ca-state", str(ca_state), "--ca-password-dir", str(passwords),
                            "--ca-image", ca_image]
                services.append("security-step-ca.service")
            if mode == "external-spiffe":
                options += ["--spiffe-socket", str(sio), "--spiffe-output", str(shared)]
                services.append("security-spiffe.service")
            command(sys.executable, "-B", str(script), "--output", str(output), "--vault-runtime", str(active),
                    "--auth-runtime", str(auth), "--db-runtime", str(db), "--keycloak-image", keycloak_image,
                    "--pki-mode", mode, *options)
            command("env", f"QUADLET_UNIT_DIRS={output}", "systemd-analyze", "--user",
                    "--generators=true", "verify", *services)
            assert (output / "security-step-ca.container").exists() == (mode == "standalone")
        # Verify no silent fallback between providers and custom instance naming works.
        bad_fallback = private(directory, "quadlet-bad-fallback")
        rejected(lambda: command(
            sys.executable, "-B", str(script), "--output", str(bad_fallback), "--vault-runtime", str(active),
            "--auth-runtime", str(auth), "--db-runtime", str(db), "--keycloak-image", keycloak_image,
            "--pki-mode", "external-file", "--ca-state", str(ca_state),
        ))
        bad_spiffe = private(directory, "quadlet-bad-spiffe")
        rejected(lambda: command(
            sys.executable, "-B", str(script), "--output", str(bad_spiffe), "--vault-runtime", str(active),
            "--auth-runtime", str(auth), "--db-runtime", str(db), "--keycloak-image", keycloak_image,
            "--pki-mode", "external-spiffe",
        ))
        custom_out = private(directory, "quadlet-custom-instance")
        platform_net = "booeluo-pki-plat-" + secrets.token_hex(4)
        podman("network", "create", "--internal", platform_net)
        try:
            command(sys.executable, "-B", str(script), "--output", str(custom_out), "--instance", "security-custom",
                    "--vault-port", "18210", "--keycloak-port", "18453", "--ca-port", "19010",
                    "--platform-network", platform_net,
                    "--keycloak-alias", "security-idp", "--vault-alias", "security-vault",
                    "--vault-runtime", str(active), "--auth-runtime", str(auth), "--db-runtime", str(db),
                    "--keycloak-image", keycloak_image, "--pki-mode", "external-file")
            command("env", f"QUADLET_UNIT_DIRS={custom_out}", "systemd-analyze", "--user", "--generators=true",
                    "verify", "security-custom-db.service", "security-custom-keycloak.service",
                    "security-custom-openbao.service")
            assert f"Network={platform_net}" in (custom_out / "security-custom-keycloak.container").read_text()
            assert "PodmanArgs=--network-alias=security-idp " in (custom_out / "security-custom-keycloak.container").read_text()
            assert "PodmanArgs=--network-alias=security-vault " in (custom_out / "security-custom-openbao.container").read_text()
        finally:
            podman("network", "rm", platform_net)
        # Invalid non-CA transport-ca.crt fails render-quadlets validation
        bad_transport_dir = private(directory, "quadlet-bad-transport-ca")
        shutil.copytree(active, bad_transport_dir / "vault", symlinks=True)
        shutil.copyfile(pki.current_generation(active) / "server.crt", bad_transport_dir / "vault/transport-ca.crt")
        (bad_transport_dir / "vault/transport-ca.crt").chmod(0o600)
        bad_ca_out = private(directory, "quadlet-bad-ca-out")
        rejected(lambda: command(
            sys.executable, "-B", str(script), "--output", str(bad_ca_out),
            "--vault-runtime", str(bad_transport_dir / "vault"),
            "--auth-runtime", str(auth), "--db-runtime", str(db),
            "--keycloak-image", keycloak_image, "--pki-mode", "external-file",
        ))
    check(True, "Quadlet generator validates all modes, platform-network aliases, trust bundles, and prevents silent fallback")



def exercise(directory, ca_image, keycloak_image):
    stack = Stack(directory, None)
    try:
        passwords = private(directory, "passwords")
        for name in ("password", "client", "server"):
            write(passwords / name, secrets.token_urlsafe(32))
        state = private(directory, "standalone")
        pki.init_ca(state, passwords, "24h", "1h", "12h")
        ca_state = state / "ca"
        root = (ca_state / "certs/root_ca.crt").read_bytes()
        pki.init_ca(state, passwords, "24h", "1h", "12h")
        check(root == (ca_state / "certs/root_ca.crt").read_bytes(), "Standalone init preserves the CA root")
        network = stack.network("pki")
        ca_name = stack.prefix + "-step"
        podman("run", "-d", "--name", ca_name, "--label", f"booeluo.fixture={stack.prefix}",
               "--pull=never", "--network", network, "--network-alias=security-ca",
               "--userns=keep-id:uid=1000,gid=1000", "--user=1000:1000", "--read-only",
               "--read-only-tmpfs=false", "--cap-drop=ALL", "--security-opt=no-new-privileges",
               "--pids-limit=96", "--cpus=1", "--memory=384m", "--memory-swap=384m", "--ulimit=core=0:0",
               "--volume", f"{ca_state}/config:/home/step/config:ro,Z",
               "--volume", f"{ca_state}/certs:/home/step/certs:ro,Z",
               "--volume", f"{ca_state}/issuer:/home/step/secrets:ro,Z",
               "--volume", f"{ca_state}/db:/home/step/db:rw,Z",
               "--volume", f"{passwords / 'password'}:/run/ca-password:ro,Z",
               "--entrypoint", "/usr/local/bin/step-ca-unprivileged", ca_image,
               "/home/step/config/ca.json", "--password-file=/run/ca-password")
        stack.containers.append(ca_name)
        ca = ca_state / "certs/root_ca.crt"

        def ca_ready():
            return pki.step(["ca", "health", "--ca-url=https://security-ca:9000", "--root=/run/root.crt"],
                            mounts=[(ca, "/run/root.crt", "ro")], network=network)

        wait(ca_ready)
        stack.hardening(ca_name, "/bin/sh")
        inventory = json.loads(podman("inspect", ca_name))[0]
        check(all("offline" not in item["Source"] for item in inventory["Mounts"])
              and inventory["HostConfig"]["ReadonlyRootfs"],
              "CA runtime cannot see the offline root key and has a read-only root")
        worker = private(directory, "worker")
        other = private(directory, "other")
        vault = private(directory, "vault")
        pki.issue(ca_state, worker, "client", ACTOR, passwords / "client", network)
        pki.issue(ca_state, other, "client", OTHER, passwords / "client", network)
        pki.issue(ca_state, vault, "server", "127.0.0.1", passwords / "server", network)
        check(True, "Standalone step-ca issues dedicated client and server identities")
        old = pki.current_generation(worker)
        config = directory / "renew.json"
        write(config, json.dumps({"network": network, "identities": [
            {"directory": str(worker), "kind": "client", "identity": ACTOR, "renew_before_seconds": 7300},
        ]}))
        stack.stop(ca_name)
        rejected(lambda: pki.renew(config))
        check(pki.current_generation(worker) == old, "CA outage keeps the last valid generation")
        podman("start", ca_name)
        wait(ca_ready)
        pki.renew(config)
        refreshed = pki.current_generation(worker)
        check(old != refreshed and (old / "client.key").read_bytes() != (refreshed / "client.key").read_bytes()
              and (refreshed / "ca.crt").read_bytes() == root, "Live CA rekeys after restart without changing trust")
        rejected(lambda: pki.validate(refreshed, "client", OTHER))
        wrong_usage = private(directory, "wrong-usage")
        for source, target in (("server.crt", "client.crt"), ("server.key", "client.key"), ("ca.crt", "ca.crt")):
            shutil.copyfile(pki.current_generation(vault) / source, wrong_usage / target)
            (wrong_usage / target).chmod(0o600)
        rejected(lambda: pki.validate(wrong_usage, "client", ACTOR))
        unauthorized = private(directory, "unauthorized")
        rejected(lambda: pki.issue(ca_state, unauthorized, "client", OTHER,
                                   passwords / "password", network))
        check(True, "Wrong identity, wrong usage and unauthorized enrollment fail closed")
        server_previous = pki.current_generation(vault)
        write(config, json.dumps({"network": network, "identities": [
            {"directory": str(vault), "kind": "server", "identity": "127.0.0.1", "renew_before_seconds": 48000,
             "ca_state": str(ca_state), "server_provisioner_password": str(passwords / "server")},
        ]}))
        pki.renew(config)
        check(server_previous != pki.current_generation(vault), "Standalone server leaf rekeys")
        operator = private(directory, "operator")
        pki.issue(ca_state, operator, "client",
                  "spiffe://security.example.internal/workload/operator", passwords / "client", network)
        live = standalone_auth(stack, ca, vault, worker, other, pki.current_generation(operator),
                               passwords, ca_state, network)
        stack.stop(live)
        stack.stop(ca_name)

        external = private(directory, "external")
        ext = create_ca(directory, "external-root")
        leaf(external / "server", "vault", ext, "serverAuth", "IP:127.0.0.1")
        shutil.copyfile(ext.with_suffix(".crt"), external / "ca.crt")
        (external / "ca.crt").chmod(0o600)
        active = private(directory, "active")
        pki.activate(external, active, "server", "127.0.0.1")
        rejected(lambda: pki.activate(external, active, "server", "127.0.0.2"))
        rejected(lambda: pki.activate(unauthorized, active, "server", "127.0.0.1"))
        previous = pki.current_generation(active)
        (external / "server.key").write_bytes((refreshed / "client.key").read_bytes())
        rejected(lambda: pki.activate(external, active, "server", "127.0.0.1"))
        check(pki.current_generation(active) == previous, "External file rejects missing, wrong SAN and mismatched keys")
        external_reload(stack, external, active, ext)
        ca_rotation_overlap(stack)
        expire_leaf(external / "server", ext)
        rejected(lambda: pki.activate(external, active, "server", "127.0.0.1"))
        check(True, "Expired external certificate fails activation")

        # Dual DNS+IP server leaf (for mesh/platform DNS + loopback probes) passes; wildcard and URI-mixed fail
        dual = private(directory, "dual-san-server")
        leaf(dual / "server", "openbao.internal", ext, "serverAuth", "DNS:openbao.internal,IP:127.0.0.1")
        shutil.copyfile(ext.with_suffix(".crt"), dual / "ca.crt")
        (dual / "ca.crt").chmod(0o600)
        pki.validate(dual, "server", "127.0.0.1")
        pki.validate(dual, "server", "openbao.internal")
        wildcard = private(directory, "wildcard-server")
        leaf(wildcard / "server", "wildcard", ext, "serverAuth", "DNS:*.example.internal")
        shutil.copyfile(ext.with_suffix(".crt"), wildcard / "ca.crt")
        (wildcard / "ca.crt").chmod(0o600)
        rejected(lambda: pki.validate(wildcard, "server", "openbao.example.internal"))
        mixed = private(directory, "mixed-uri-server")
        leaf(mixed / "server", "mixed", ext, "serverAuth", f"DNS:openbao.internal,URI:{ACTOR}")
        shutil.copyfile(ext.with_suffix(".crt"), mixed / "ca.crt")
        (mixed / "ca.crt").chmod(0o600)
        rejected(lambda: pki.validate(mixed, "server", "openbao.internal"))
        check(True, "Server SAN validation accepts dual DNS+IP leaves and rejects wildcard or URI-mixed SANs")

        # Multi-CA PKCS#12 truststore builder for Keycloak workload CA rotation overlap
        ts_dir = private(directory, "truststore-test")
        ext2 = create_ca(directory, "external-root-2")
        ts_bundle = ts_dir / "overlap.pem"
        write(ts_bundle, ext.with_suffix(".crt").read_text() + ext2.with_suffix(".crt").read_text())
        ts_pw = ts_dir / "store.pw"
        write(ts_pw, secrets.token_urlsafe(24) + "\n")
        ts_out = ts_dir / "workload-truststore.p12"
        pki.build_truststore(ts_bundle, ts_out, ts_pw)
        assert (ts_out.stat().st_mode & 0o777) == 0o600
        ts_list = command("keytool", "-list", "-keystore", str(ts_out), "-storetype", "PKCS12",
                          "-storepass:file", str(ts_pw))
        assert "ca-1" in ts_list and "ca-2" in ts_list
        # Atomic replacement with single CA removes old alias
        single_bundle = ts_dir / "single.pem"
        shutil.copyfile(ext2.with_suffix(".crt"), single_bundle)
        single_bundle.chmod(0o600)
        pki.build_truststore(single_bundle, ts_out, ts_pw)
        ts_list2 = command("keytool", "-list", "-keystore", str(ts_out), "-storetype", "PKCS12",
                           "-storepass:file", str(ts_pw))
        assert "ca-1" in ts_list2 and "ca-2" not in ts_list2
        short_pw = ts_dir / "short.pw"
        write(short_pw, "too-short\n")
        rejected(lambda: pki.build_truststore(single_bundle, ts_out, short_pw))
        rejected(lambda: pki.build_truststore(dual / "server.crt", ts_out, ts_pw))
        check(True, "PKCS#12 truststore builder validates multi-CA bundles, uses password files, and rotates atomically")
        if keycloak_image:
            generated_units(directory, active, ca_state, passwords, ca_image, keycloak_image)
    finally:
        stack.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tmpdir", type=Path, required=True)
    parser.add_argument("--ca-image", required=True)
    parser.add_argument("--keycloak-image", help="also validate generated Quadlets")
    args = parser.parse_args()
    os.umask(0o077)
    pki.rootless()
    if command("findmnt", "--target", str(args.tmpdir), "--noheadings", "--output", "FSTYPE") != "tmpfs":
        parser.error("fixture parent must be on tmpfs")
    with tempfile.TemporaryDirectory(prefix="security-pki-", dir=args.tmpdir) as directory:
        exercise(Path(directory), args.ca_image, args.keycloak_image)


if __name__ == "__main__":
    main()
