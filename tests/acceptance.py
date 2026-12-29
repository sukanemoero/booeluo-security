#!/usr/bin/env python3
"""Live acceptance against disposable Rootless Podman containers."""
import argparse
import base64
import configparser
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib import error, parse, request
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
QUADLET = ROOT / "deploy/quadlet"


def command(*args, stdin=None):
    if shutil.which("rtk"):
        args = ("rtk", "proxy", *args)
    result = subprocess.run(args, input=stdin, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=240, check=False)
    if result.returncode:
        text = result.stderr.decode(errors="replace")[-2400:]
        raise RuntimeError(f"{args[:5]} exited {result.returncode}: {text}")
    return result.stdout.decode().strip()


def podman(*args):
    return command("podman", *args)


def write(path, value):
    path.write_text(value, encoding="utf-8")
    path.chmod(0o600)


def jsonfile(path, value):
    write(path, json.dumps(value))


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def check(condition, label):
    if not condition:
        raise AssertionError(label)
    print(f"PASS {label}", flush=True)


def wait(probe):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            return probe()
        except (OSError, ValueError, AssertionError, http.client.HTTPException, RuntimeError) as exc:
            failure = str(exc)
            time.sleep(1)
    raise RuntimeError(f"startup deadline exceeded: {failure}")


def tls_context(ca, cert=None):
    ctx = ssl.create_default_context(cafile=str(ca))
    if cert:
        ctx.load_cert_chain(str(cert.with_suffix(".crt")), str(cert.with_suffix(".key")))
    return ctx


def create_ca(directory, name):
    ca = directory / name
    command("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", f"/CN={name}", "-keyout", str(ca.with_suffix(".key")),
            "-out", str(ca.with_suffix(".crt")), "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return ca


def csr(path, subject):
    command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", f"/CN={subject}", "-keyout", str(path.with_suffix(".key")),
            "-out", str(path.with_suffix(".csr")))
    return path.with_suffix(".csr").read_text()


def leaf(path, subject, ca, eku, san=None):
    csr(path, subject)
    ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
    ext += "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
    ext += f"extendedKeyUsage={eku}\n"
    if san:
        ext += f"subjectAltName={san}\n"
    write(path.with_suffix(".ext"), ext)
    command("openssl", "x509", "-req", "-in", str(path.with_suffix(".csr")),
            "-CA", str(ca.with_suffix(".crt")), "-CAkey", str(ca.with_suffix(".key")),
            "-set_serial", f"0x{secrets.token_hex(16)}", "-days", "1",
            "-extfile", str(path.with_suffix(".ext")), "-out", str(path.with_suffix(".crt")))


class ConnectProxy:
    """Minimal loopback HTTP CONNECT tunnel for testing explicit_proxy without terminating TLS."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.requests = 0
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        upstream = None
        try:
            client.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 4096:
                chunk = client.recv(1024)
                if not chunk:
                    return
                buf += chunk
            first = buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                return
            host, raw_port = parts[1].rsplit(":", 1)
            if host not in ("127.0.0.1", "localhost", "::1", "[::1]"):
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            upstream = socket.create_connection((host.strip("[]"), int(raw_port)), timeout=5)
            with self._lock:
                self.requests += 1
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            client.settimeout(15)
            upstream.settimeout(15)

            def pipe(src, dst):
                try:
                    while data := src.recv(8192):
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join(15)
            t2.join(15)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream:
                try:
                    upstream.close()
                except OSError:
                    pass

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(3)


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HTTP:
    def __init__(self, origin, context, cookies=False):
        self.origin = origin
        handlers = [request.ProxyHandler({}), request.HTTPSHandler(context=context), NoRedirect()]
        if cookies:
            handlers.append(request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.http = request.build_opener(*handlers)

    def call(self, path, status=200, *, data=None, form=None, token=None, method=None, headers=None):
        url = parse.urljoin(self.origin, path)
        if parse.urlsplit(url).netloc != parse.urlsplit(self.origin).netloc or not url.startswith("https://"):
            raise AssertionError("request escaped fixture origin")
        headers = dict(headers or {})
        payload = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(data).encode()
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            payload = parse.urlencode(form).encode()
        if token:
            headers["X-Vault-Token"] = token
        message = request.Request(url, data=payload, headers=headers, method=method)
        try:
            response = self.http.open(message, timeout=40)
        except error.HTTPError as exc:
            response = exc
        with response:
            expected = (status,) if isinstance(status, int) else status
            if response.status not in expected:
                raise AssertionError(f"{message.get_method()} {parse.urlsplit(url).path}: "
                                     f"expected {expected}, received {response.status}")
            return response.headers, response.read(2**20)

    def json(self, path, status=200, **kwargs):
        _, body = self.call(path, status, **kwargs)
        return json.loads(body) if body else None


class Stack:
    def __init__(self, directory, image):
        self.directory = directory
        self.image = image
        self.prefix = "booeluo-security-test-" + secrets.token_hex(6)
        self.networks = []
        self.containers = []

    def unit(self, role):
        unit = configparser.ConfigParser(interpolation=None, strict=False)
        unit.read(QUADLET / f"security-{role}.container.in")
        return unit["Container"]

    def network(self, role):
        name = f"{self.prefix}-{role}"
        podman("network", "create", "--internal", "--label", f"booeluo.fixture={self.prefix}", name)
        self.networks.append(name)
        return name

    def start(self, role, network, *args, publish=None, instance=None):
        unit = self.unit(role)
        name = f"{self.prefix}-{instance or role}"
        image = self.image if role == "keycloak" else unit["Image"]
        options = ["--detach", "--name", name, "--label", f"booeluo.fixture={self.prefix}",
                   "--pull=never", "--network", network, "--user", unit["User"],
                   "--userns", unit["UserNS"], "--read-only", "--read-only-tmpfs=false",
                   "--cap-drop=ALL", "--security-opt=no-new-privileges", *unit["PodmanArgs"].split()]
        if publish:
            options += ["--publish", f"127.0.0.1:{publish}"]
        # Image and argv follow the container options.
        try:
            podman("run", *options, *args, image, *self.entry_args[role])
        finally:
            listing = podman("ps", "-a", "--filter", f"label=booeluo.fixture={self.prefix}",
                             "--format", "{{.Names}}").splitlines()
            if name in listing:
                self.containers.append(name)
        inspected = json.loads(podman("inspect", name))[0]
        state = inspected["HostConfig"]
        assert state["ReadonlyRootfs"] and not state["Privileged"] and state["Memory"] > 0
        assert state["PidsLimit"] > 0 and state["CpuQuota"] > 0
        assert all(binding["HostIp"] == "127.0.0.1"
                   for bindings in (state["PortBindings"] or {}).values() for binding in bindings)
        assert all(not mount["Source"].endswith(".sock") and not mount["Destination"].endswith(".sock")
                   for mount in inspected["Mounts"])
        return name

    def stop(self, name):
        podman("stop", "--time=12", name)

    def close(self):
        for name in reversed(self.containers):
            podman("rm", "--force", "--time=10", name)
        for name in reversed(self.networks):
            podman("network", "rm", name)

    def hardening(self, name, shell):
        status = podman("exec", name, shell, "-c", "cat /proc/1/status")
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        check(fields["Uid"].split()[0] != "0" and int(fields["CapEff"], 16) == 0
              and fields["NoNewPrivs"].strip() == "1" and fields["Seccomp"].strip() == "2",
              f"{name.rsplit(chr(45), 1)[-1]} effective non-root/capabilities/NNP/seccomp")

    def vault(self, instance=None, *, reuse_ca=None):
        directory = self.directory
        if instance:
            directory /= instance
            directory.mkdir(mode=0o700)
        runtime = directory / "vault"
        runtime.mkdir(mode=0o700)
        state = directory / "raft"
        state.mkdir(mode=0o700)
        vault_ca = reuse_ca or create_ca(directory, "vault-transport")
        leaf(runtime / "server", "vault", vault_ca, "serverAuth", "IP:127.0.0.1")
        shutil.copyfile(vault_ca.with_suffix(".crt"), runtime / "transport-ca.crt")
        for name in ("operator", "worker", "other", "frontend", "core"):
            leaf(directory / name, name, vault_ca, "clientAuth")
        host_port = port()
        url = f"https://127.0.0.1:{host_port}"
        hcl = (ROOT / "deploy/openbao/bao.hcl").read_text().replace("https://127.0.0.1:18200", url)
        write(runtime / "bao.hcl", hcl)
        self.entry_args = {"openbao": ["server", "-config=/run/security/bao.hcl"]}
        name = self.start("openbao", self.network("vault" if not instance else instance),
                          "--entrypoint", "/usr/bin/bao",
                          "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m",
                          "--volume", f"{runtime}:/run/security:ro,Z",
                          "--volume", f"{state}:/bao/state:rw,Z", publish=f"{host_port}:8200", instance=instance)
        clients = {who: HTTP(url, tls_context(vault_ca.with_suffix(".crt"), directory / who))
                   for who in ("operator", "worker", "other", "frontend", "core")}
        return name, clients, url, vault_ca.with_suffix(".crt")

    def identity(self, callback=None, bridge=None, *, enable_admin=False, api_callback=None, bcl_url=None):
        auth = self.directory / "auth"
        db = self.directory / "db"
        auth.mkdir(mode=0o700)
        db.mkdir(mode=0o700)
        (auth / "import").mkdir(mode=0o700)
        dbdata = self.directory / "pgdata"
        dbdata.mkdir(mode=0o700)
        dbca = create_ca(self.directory, "db-transport")
        authca = create_ca(self.directory, "auth-transport")
        leaf(db / "server", "security-db", dbca, "serverAuth", "DNS:security-db")
        leaf(auth / "db-client", "keycloak", dbca, "clientAuth")
        leaf(auth / "server", "localhost", authca, "serverAuth", "DNS:localhost,DNS:fixture-idp")
        command("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(auth / "db-client.key"),
                "-outform", "DER", "-out", str(auth / "db-client.der"))
        shutil.copyfile(dbca.with_suffix(".crt"), auth / "db-ca.crt")
        shutil.copyfile(dbca.with_suffix(".crt"), db / "client-ca.crt")
        shutil.copyfile(authca.with_suffix(".crt"), auth / "bcl-ca.crt")
        shutil.copyfile(ROOT / "deploy/postgres/pg_hba.conf", db / "pg_hba.conf")
        write(db / "bootstrap-password", secrets.token_urlsafe(32))
        host_port = port()
        origin = f"https://localhost:{host_port}"
        if callback is None:
            callback = f"https://localhost:{port()}/core/auth/callback"
        if api_callback is None:
            api_callback = f"https://localhost:{port()}/api/auth/callback"
        password = secrets.token_urlsafe(32)
        mfa_password = secrets.token_urlsafe(32)
        admin_password = secrets.token_urlsafe(32)
        api_secret = secrets.token_urlsafe(32)
        rs_secret = secrets.token_urlsafe(32)
        gateway_secret = secrets.token_urlsafe(32)
        ops_password = secrets.token_urlsafe(32)
        realm = json.loads((ROOT / "deploy/keycloak/realm.json").read_text())
        for client in realm["clients"]:
            if client["clientId"] == "core-browser":
                client["redirectUris"] = [callback]
                client["attributes"]["post.logout.redirect.uris"] = callback
            elif client["clientId"] == "core-api-client":
                client["secret"] = api_secret
                client["redirectUris"] = [api_callback]
                client["attributes"]["post.logout.redirect.uris"] = api_callback
                if bcl_url:
                    client["attributes"]["backchannel.logout.url"] = bcl_url
            elif client["clientId"] == "core-api":
                client["secret"] = rs_secret
            elif client["clientId"] == "frontend-gateway":
                client["secret"] = gateway_secret
        realm["users"] = [
            {"id": "dbed48ce-ec4d-4ddb-8b22-51f46c638c6d",
             "username": "fixture-user", "enabled": True,
             "firstName": "Fixture", "lastName": "User", "email": "fixture@example.invalid",
             "emailVerified": True, "credentials": [{"type": "password", "value": password}]},
            {"id": "f4c1a8b2-9e73-4c11-a05b-2c9d8e4f1a22",
             "username": "mfa-user", "enabled": True,
             "firstName": "MFA", "lastName": "User", "email": "mfa@example.invalid",
             "emailVerified": True, "requiredActions": ["CONFIGURE_TOTP"],
             "credentials": [{"type": "password", "value": mfa_password}]},
            {"username": "ops-user", "enabled": True,
             "firstName": "Ops", "lastName": "User", "email": "ops@example.invalid",
             "emailVerified": True, "realmRoles": ["backend-admin"],
             "credentials": [{"type": "password", "value": ops_password}]},
        ]
        jsonfile(auth / "import/booeluo-realm.json", realm)
        config = (ROOT / "deploy/keycloak/keycloak.conf.example").read_text()
        config = config.replace("https://localhost:18443", origin)
        config += "\ntruststore-paths=/run/security/bcl-ca.crt\n"
        if enable_admin:
            config += f"bootstrap-admin-username=fixture-admin\nbootstrap-admin-password={admin_password}\n"
        write(auth / "keycloak.conf", config)
        self.entry_args = {
            "db": self.unit("db")["Exec"].split(),
            "keycloak": self.unit("keycloak")["Exec"].split(),
        }
        init_sql = self.directory / "init-keycloak.sql"
        shutil.copyfile(ROOT / "deploy/postgres/init-keycloak.sql", init_sql)
        init_sql.chmod(0o600)
        network = self.network("identity")
        self.identity_network = network
        self.auth_ca = authca
        self.identity_meta = {
            "api_callback": api_callback, "api_secret": api_secret, "rs_secret": rs_secret,
            "mfa_password": mfa_password, "admin_password": admin_password,
            "gateway_secret": gateway_secret, "ops_password": ops_password,
        }
        dbname = self.start("db", network, "--network-alias", "security-db",
                            "--env", "POSTGRES_PASSWORD_FILE=/run/security/bootstrap-password",
                            "--env", "POSTGRES_INITDB_ARGS=--auth-local=peer --auth-host=scram-sha-256",
                            "--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                            "--volume", f"{db}:/run/security:ro,Z", "--volume", f"{dbdata}:/var/lib/postgresql/data:rw,Z",
                            "--volume", f"{init_sql}:/docker-entrypoint-initdb.d/10-keycloak.sql:ro,Z")
        wait(lambda: podman("exec", dbname, "pg_isready", "-U", "postgres"))
        # Wait for the final TCP server, not the temporary initialization socket.
        wait(lambda: podman("exec", dbname, "pg_isready", "-h", "127.0.0.1"))
        peer_network = ["--network", f"{bridge}:alias=fixture-idp"] if bridge else []
        idp = self.start("keycloak", network, *peer_network, "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m",
                         "--tmpfs", "/opt/keycloak/data:rw,nosuid,nodev,noexec,mode=1777,size=64m",
                         "--volume", f"{auth}:/run/security:ro,Z",
                         "--volume", f"{auth / 'import'}:/opt/keycloak/data/import:ro,Z",
                         publish=f"{host_port}:8443")
        browser = HTTP(origin, tls_context(authca.with_suffix(".crt")), cookies=True)
        return idp, dbname, origin, callback, password, browser


def peer_handshake(stack, client_keypair, app_ca, server_name="127.0.0.1", *, crl=None):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(stack.directory / "vault/server.crt", stack.directory / "vault/server.key")
    server.load_verify_locations(cafile=str(app_ca))
    if crl is not None:
        server.load_verify_locations(cafile=str(crl))
        server.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    server.verify_mode = ssl.CERT_REQUIRED
    client = tls_context(stack.directory / "vault-transport.crt", client_keypair)

    def accept(tube):
        with server.wrap_socket(tube, server_side=True) as conn:
            conn.sendall(b"x")

    host, peer = socket.socketpair()
    with host, peer, ThreadPoolExecutor(1) as pool:
        host.settimeout(3)
        peer.settimeout(3)
        handshake = pool.submit(accept, host)
        with client.wrap_socket(peer, server_hostname=server_name) as conn:
            assert conn.recv(1) == b"x"
        handshake.result()



def vault_acceptance(stack):
    name, clients, url, ca = stack.vault()
    operator, worker, other, frontend, core_role = (
        clients[key] for key in ("operator", "worker", "other", "frontend", "core")
    )
    health = "/v1/sys/health"
    wait(lambda: operator.json(health, 501))
    check(operator.json(health, 501)["initialized"] is False, "OpenBao starts uninitialized over mTLS")
    try:
        HTTP(url, tls_context(ca)).json(health, 501)
    except (ssl.SSLError, error.URLError, http.client.RemoteDisconnected):
        print("PASS OpenBao denies TLS without client certificate", flush=True)
    else:
        raise AssertionError("OpenBao accepted a TLS peer without a client certificate")
    init = operator.json("/v1/sys/init", data={"secret_shares": 1, "secret_threshold": 1})
    key, root = init["keys_base64"][0], init["root_token"]
    check(operator.json(health, 503)["sealed"], "OpenBao is sealed after explicit init")
    check(not operator.json("/v1/sys/unseal", data={"key": key})["sealed"], "OpenBao manual unseal")

    def setup(path, data):
        return operator.json("/v1/" + path, (200, 204), data=data, token=root)

    setup("sys/mounts/kv", {"type": "kv", "options": {"version": "2"}})
    setup("sys/mounts/pki", {"type": "pki"})
    setup("sys/auth/cert", {"type": "cert"})
    setup("sys/policies/acl/backend-example", {"policy":
          (ROOT / "deploy/openbao/policies/backend-example.hcl").read_text()})
    setup("sys/policies/acl/other", {"policy": 'path "kv/data/other" { capabilities = ["read"] }'})
    setup("sys/policies/acl/frontend", {"policy": 'path "kv/data/frontend" { capabilities = ["read"] }'})
    setup("sys/policies/acl/core", {"policy": 'path "kv/data/core" { capabilities = ["read"] }'})
    for cert, policy in (("worker", "backend-example"), ("other", "other"),
                         ("frontend", "frontend"), ("core", "core")):
        setup("auth/cert/certs/" + cert, {
            "certificate": (stack.directory / f"{cert}.crt").read_text(),
            "token_policies": [policy], "token_ttl": "1m", "token_max_ttl": "3m",
            "token_no_default_policy": True,
        })
    sentinel = secrets.token_urlsafe(24)
    sentinel_v2 = secrets.token_urlsafe(24)
    for version in (sentinel, sentinel_v2):
        setup("kv/data/provider-example", {"data": {"credential": version}})
    setup("kv/data/other", {"data": {"credential": secrets.token_urlsafe(24)}})
    setup("kv/data/frontend", {"data": {"session_salt": "non-provider"}})
    setup("kv/data/core", {"data": {"internal_flag": "non-provider"}})
    ca_pem = setup("pki/root/generate/internal",
                   {"common_name": "disposable application CA", "ttl": "12h"})["data"]["certificate"]
    setup("pki/roles/backend-example", {"allowed_domains": ["backend.example.internal"],
          "allow_bare_domains": True, "allow_subdomains": False, "allow_localhost": False,
          "allow_ip_sans": False, "server_flag": False, "client_flag": True, "max_ttl": "10m"})

    def login(client, role):
        return client.json("/v1/auth/cert/login", data={"name": role})["auth"]["client_token"]

    worker_token = login(worker, "worker")
    other_token = login(other, "other")
    frontend_token = login(frontend, "frontend")
    core_token = login(core_role, "core")
    worker.json("/v1/auth/cert/login", (400, 403), data={"name": "other"})
    worker.json("/v1/kv/data/other", 403, token=worker_token)
    other.json("/v1/kv/data/provider-example", 403, token=other_token)
    frontend.json("/v1/kv/data/provider-example", 403, token=frontend_token)
    core_role.json("/v1/kv/data/provider-example", 403, token=core_token)
    frontend.json("/v1/auth/cert/login", (400, 403), data={"name": "worker"})
    core_role.json("/v1/auth/cert/login", (400, 403), data={"name": "worker"})
    worker.json("/v1/kv/metadata", 403, method="LIST", token=worker_token)
    worker.json("/v1/kv/data/provider-example", 403, data={"data": {"credential": "denied"}}, token=worker_token)
    check(True, "OpenBao certificate role, cross-resource read/list/write, and Core/Frontend AI secret denials")
    previous = worker.json("/v1/kv/data/provider-example?version=1", token=worker_token)["data"]
    current = worker.json("/v1/kv/data/provider-example", token=worker_token)["data"]
    check(previous["data"]["credential"] == sentinel and current["metadata"]["version"] == 2,
          "OpenBao KV version binding")
    # Credential rotation and soft-deleted version failure handling
    sentinel_v3 = secrets.token_urlsafe(24)
    setup("kv/data/provider-example", {"data": {"credential": sentinel_v3}})
    setup("kv/delete/provider-example", {"versions": [2]})
    deleted_v2 = worker.json("/v1/kv/data/provider-example?version=2", 404, token=worker_token)
    v3_data = worker.json("/v1/kv/data/provider-example?version=3", token=worker_token)["data"]
    check(deleted_v2["data"]["data"] is None and v3_data["data"]["credential"] == sentinel_v3
          and worker.json("/v1/kv/data/provider-example?version=1", token=worker_token)["data"]["data"]["credential"] == sentinel,
          "OpenBao credential rotation preserves pinned active versions and fails cleanly on deleted versions")

    cert = stack.directory / "application"
    pem = csr(cert, "backend.example.internal")
    result = worker.json("/v1/pki/sign/backend-example", data={"csr": pem, "ttl": "5m"},
                         token=worker_token)["data"]
    bad_pem = csr(stack.directory / "invalid-app", "other.example.internal")
    worker.json("/v1/pki/sign/backend-example", 400,
                data={"csr": bad_pem, "ttl": "5m"}, token=worker_token)
    other.json("/v1/pki/sign/backend-example", 403,
               data={"csr": pem, "ttl": "5m"}, token=other_token)
    write(cert.with_suffix(".crt"), result["certificate"])
    app_ca = stack.directory / "application-ca.crt"
    write(app_ca, ca_pem)
    command("openssl", "verify", "-purpose", "sslclient", "-verify_hostname", "backend.example.internal",
            "-CAfile", str(app_ca), str(cert.with_suffix(".crt")))
    for extra in (("-verify_hostname", "other.example.internal"),
                  ("-attime", str(int(time.time() + 600)))):
        try:
            command("openssl", "verify", "-CAfile", str(app_ca), *extra, str(cert.with_suffix(".crt")))
        except RuntimeError:
            continue
        raise AssertionError("application PKI accepted wrong name or expired certificate")
    check(True, "OpenBao CSR issuance, role restriction, valid chain/name and expiry verification")
    peer_handshake(stack, cert, app_ca)
    for keypair, server_name in ((cert, "wrong.example.internal"), (stack.directory / "operator", "127.0.0.1")):
        try:
            peer_handshake(stack, keypair, app_ca, server_name)
        except (ssl.SSLError, ConnectionError):
            continue
        raise AssertionError("fresh TLS handshake accepted the wrong name or an untrusted client CA")
    check(True, "Fresh application mTLS accepts the issued peer and rejects wrong name and client CA")
    setup("pki/revoke", {"serial_number": result["serial_number"]})
    _, crl = operator.call("/v1/pki/crl/pem")
    crlfile = stack.directory / "application.crl"
    crlfile.write_bytes(crl)
    try:
        command("openssl", "verify", "-crl_check", "-CRLfile", str(crlfile),
                "-CAfile", str(app_ca), str(cert.with_suffix(".crt")))
    except RuntimeError as exc:
        if "certificate revoked" not in str(exc):
            raise
    else:
        raise AssertionError("revoked certificate accepted with current CRL")
    # Live TLS handshake with VERIFY_CRL_CHECK_LEAF rejects the revoked cert and accepts an active cert
    active_cert = stack.directory / "application-active"
    active_res = worker.json("/v1/pki/sign/backend-example",
                             data={"csr": csr(active_cert, "backend.example.internal"), "ttl": "5m"},
                             token=worker_token)["data"]
    write(active_cert.with_suffix(".crt"), active_res["certificate"])
    peer_handshake(stack, active_cert, app_ca, crl=crlfile)
    try:
        peer_handshake(stack, cert, app_ca, crl=crlfile)
    except (ssl.SSLError, ConnectionError):
        pass
    else:
        raise AssertionError("live CRL-enforcing TLS handshake accepted revoked certificate")
    check(True, "OpenBao PKI revocation enforced by current CRL in OpenSSL and live mTLS handshakes")
    worker.json("/v1/auth/token/renew-self", data={}, token=worker_token)
    worker.json("/v1/auth/token/revoke-self", 204, data={}, token=worker_token)
    worker.json("/v1/kv/data/provider-example", 403, token=worker_token)
    operator.json("/v1/auth/token/revoke-self", 204, data={}, token=root)
    operator.json("/v1/sys/mounts", 403, token=root)
    check(True, "OpenBao token renewal, revocation and bootstrap root retirement")
    audit = (stack.directory / "raft/audit.log").read_text()
    runtime_data = "\n".join(podman(*args) for args in (
        ("logs", name), ("top", name, "args"),
        ("inspect", name, "--format", "{{json .Config.Env}}"),
    ))
    check(all(secret not in runtime_data for secret in (sentinel, root, key, worker_token)),
          "OpenBao logs, process arguments and environment omit fixture secrets")
    check(sentinel not in audit and root not in audit and "hmac-sha256:" in audit,
          "OpenBao audit hashes fixture credential and root token")

    stack.stop(name)
    podman("start", name)
    wait(lambda: operator.json(health, 503))
    operator.json("/v1/sys/unseal", data={"key": key})
    worker.json("/v1/kv/data/provider-example?version=1", token=login(worker, "worker"))
    check(True, "OpenBao restart reseals and preserves encrypted Raft contents")
    stack.hardening(name, "/bin/sh")
    return name


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def decode_b64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def totp_code(raw_secret, now=None):
    key = raw_secret.encode("ascii")
    counter = int((time.time() if now is None else now) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_jwt_signature(token, jwks, folder):
    header_segment, claims_segment, signature = token.split(".")
    header, claims = (json.loads(decode_b64(part)) for part in (header_segment, claims_segment))
    assert header["alg"] == "RS256"
    key, = [key for key in jwks["keys"] if key["kid"] == header["kid"] and key["use"] == "sig"]
    cert = folder / "jwks-cert.pem"
    pub = folder / "jwks-pub.pem"
    sig = folder / "oidc-signature"
    message = folder / "oidc-message"
    write(cert, ssl.DER_cert_to_PEM_cert(base64.b64decode(key["x5c"][0])))
    write(pub, command("openssl", "x509", "-in", str(cert), "-pubkey", "-noout"))
    sig.write_bytes(decode_b64(signature))
    write(message, f"{header_segment}.{claims_segment}")
    command("openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig), str(message))
    return header, claims


def verify_id_token(token, jwks, issuer, nonce, folder):
    _, claims = verify_jwt_signature(token, jwks, folder)
    return (claims["iss"] == issuer and claims["aud"] == "core-browser" and claims["nonce"] == nonce
            and claims["iat"] <= int(time.time()) < claims["exp"] and 0 < claims["exp"] - claims["iat"] <= 600)


def identity_acceptance(stack):
    from html.parser import HTMLParser

    class FormParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.forms = {}
            self.current = None

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "form":
                fid = attrs.get("id") or "default"
                self.current = {"action": attrs.get("action"), "inputs": {}}
                self.forms[fid] = self.current
            elif tag == "input" and self.current is not None and attrs.get("name"):
                self.current["inputs"][attrs["name"]] = attrs.get("value", "")

        def handle_endtag(self, tag):
            if tag == "form":
                self.current = None

    bcl_url = "https://bcl-sink:8444/logout"
    idp, db, origin, callback, password, browser = stack.identity(enable_admin=True, bcl_url=bcl_url)
    issuer = origin + "/realms/booeluo"
    discovery = wait(lambda: browser.json(issuer + "/.well-known/openid-configuration"))
    check(discovery["issuer"] == issuer and discovery["authorization_response_iss_parameter_supported"]
          and "S256" in discovery["code_challenge_methods_supported"]
          and {"aal1", "aal2"} <= set(discovery.get("acr_values_supported", [])),
          "Keycloak discovery pins issuer and advertises RFC 9207, S256, and LoA ACR values")

    # Start a hardened TLS-only back-channel logout capture sink on the internal identity network
    sink_dir = stack.directory / "bcl-sink"
    sink_dir.mkdir(mode=0o700)
    leaf(sink_dir / "server", "bcl-sink", stack.auth_ca, "serverAuth", "DNS:bcl-sink")
    sink_out = stack.directory / "bcl-capture"
    sink_out.mkdir(mode=0o700)
    sink_name = stack.prefix + "-bcl-sink"
    sink_script = (
        'exec perl -e \''
        'use IPC::Open2; use IO::Handle; '
        'open2(my $out, my $in, "stdbuf -o0 openssl s_server -4 -accept 0.0.0.0:8444 '
        '-cert /run/sink/server.crt -key /run/sink/server.key -quiet"); '
        'open my $log, ">>", "/run/capture/requests.log" or die $!; '
        '$log->autoflush(1); my $buf = ""; '
        'while (sysread($out, my $c, 4096)) { '
        '$buf .= $c; '
        'while ((my $sep = index($buf, "\\r\\n\\r\\n")) >= 0) { '
        'my $hdr = substr($buf, 0, $sep); '
        'my $cl = 0; if ($hdr =~ /^Content-Length:\\s*(\\d+)/mi) { $cl = int($1); } '
        'last if length($buf) < $sep + 4 + $cl; '
        'my $req = substr($buf, 0, $sep + 4 + $cl, ""); '
        'print $log $req . "\\n"; '
        'syswrite($in, "HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n"); '
        '} }\''
    )
    podman("run", "-d", "--name", sink_name, "--label", f"booeluo.fixture={stack.prefix}",
           "--pull=never", "--network", stack.identity_network, "--network-alias", "bcl-sink",
           "--user", "999:999", "--userns", "keep-id:uid=999,gid=999",
           "--read-only", "--read-only-tmpfs=false", "--cap-drop=ALL",
           "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m",
           "--memory-swap=64m", "--cpus=0.5", "--ulimit=core=0:0",
           "--volume", f"{sink_dir}:/run/sink:ro,Z",
           "--volume", f"{sink_out}:/run/capture:rw,Z",
           "--entrypoint", "/bin/sh", stack.unit("db")["Image"], "-c", sink_script)
    stack.containers.append(sink_name)
    # Wait until bcl-sink is actually listening on TCP 8444 (0x20FC) before triggering logout delivery.
    def bcl_sink_ready():
        state = podman("inspect", "--format", "{{.State.Status}}", sink_name)
        assert state == "running", f"bcl-sink exited early: {podman('logs', sink_name)}"
        podman("exec", sink_name, "perl", "-e",
               'open my $f, "<", "/proc/net/tcp" or exit 1; '
               'while (<$f>) { exit 0 if /^\\s*\\d+:\\s+[0-9A-F]+:20FC\\s+[0-9A-F]+:0000\\s+0A\\b/i } exit 1')
        return True
    wait(bcl_sink_ready)

    verifier = secrets.token_urlsafe(48)
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    pkce = {"client_id": "core-browser", "response_type": "code", "scope": "openid",
            "redirect_uri": callback, "state": state, "nonce": nonce, "code_challenge_method": "S256",
            "code_challenge": b64(hashlib.sha256(verifier.encode()).digest())}
    auth = discovery["authorization_endpoint"]
    browser.call(auth + "?" + parse.urlencode(pkce | {"redirect_uri": origin + "/wrong"}), 400)
    headers, _ = browser.call(auth + "?" + parse.urlencode({key: val for key, val in pkce.items()
                              if not key.startswith("code_challenge")}), (302, 400))
    if "Location" in headers:
        assert parse.parse_qs(parse.urlsplit(headers["Location"]).query).get("error") == ["invalid_request"]
    _, html = browser.call(auth + "?" + parse.urlencode(pkce))
    parsed = FormParser()
    parsed.feed(html.decode())
    assert parsed.forms["kc-form-login"]["action"]
    redirect, _ = browser.call(parsed.forms["kc-form-login"]["action"], (302, 303),
                               form={"username": "fixture-user", "password": password})
    target = parse.urlsplit(redirect["Location"])
    params = parse.parse_qs(target.query)
    check(target._replace(query="").geturl() == callback and params["state"] == [state]
          and params["iss"] == [issuer], "Keycloak real password login and exact callback issuer/state")
    form = {"grant_type": "authorization_code", "client_id": "core-browser", "redirect_uri": callback,
            "code": params["code"][0], "code_verifier": verifier}
    token_url = discovery["token_endpoint"]
    tokens = browser.json(token_url, form=form)
    jwks = browser.json(discovery["jwks_uri"])
    check(verify_id_token(tokens["id_token"], jwks, issuer, nonce, stack.directory)
          and not verify_id_token(tokens["id_token"], jwks, issuer, "wrong-nonce", stack.directory)
          and not verify_id_token(tokens["id_token"], jwks, origin, nonce, stack.directory),
          "Keycloak ID token signature, issuer, audience, nonce and lifetime (fixture verifier)")
    header_segment, claim_segment, _ = tokens["access_token"].split(".")
    access_header = json.loads(decode_b64(header_segment))
    claims = json.loads(decode_b64(claim_segment))
    print(f"OBSERVED Keycloak browser access token header typ={access_header.get('typ')!r}; "
          f"client_id present={bool(claims.get('client_id'))}", flush=True)
    refresh = {"grant_type": "refresh_token", "client_id": "core-browser",
               "refresh_token": tokens["refresh_token"]}
    rotated = browser.json(token_url, form=refresh)
    check(rotated["refresh_token"] != refresh["refresh_token"], "Keycloak rotates refresh tokens")
    browser.json(token_url, 400, form=refresh)
    logout = discovery["end_session_endpoint"] + "?" + parse.urlencode({
        "id_token_hint": rotated["id_token"], "post_logout_redirect_uri": callback,
    })
    response, _ = browser.call(logout, (302, 303))
    check(response["Location"].split("?")[0] == callback, "Keycloak rejects refresh reuse and logs out")
    browser.json(token_url, 400, form=form)
    browser.json(token_url, 400, form=refresh | {"refresh_token": rotated["refresh_token"]})

    # Verify hardened realm identity policies (WebAuthn, passkey, TOTP, recovery required actions)
    plain = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")))
    admin_tok = plain.json(
        origin + "/realms/master/protocol/openid-connect/token",
        form={"client_id": "admin-cli", "grant_type": "password",
              "username": "fixture-admin", "password": stack.identity_meta["admin_password"]},
    )["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}
    realm_cfg = plain.json(origin + "/admin/realms/booeluo", headers=admin_headers)
    req_actions = {item["alias"]: item["enabled"]
                   for item in plain.json(origin + "/admin/realms/booeluo/authentication/required-actions",
                                          headers=admin_headers)}
    check(
        realm_cfg["webAuthnPolicyUserVerificationRequirement"] == "required"
        and realm_cfg["webAuthnPolicyPasswordlessUserVerificationRequirement"] == "required"
        and realm_cfg["otpPolicyType"] == "totp" and not realm_cfg["otpPolicyCodeReusable"]
        and req_actions.get("CONFIGURE_TOTP") and req_actions.get("webauthn-register")
        and req_actions.get("webauthn-register-passwordless")
        and req_actions.get("CONFIGURE_RECOVERY_AUTHN_CODES"),
        "Realm enforces WebAuthn/passkey user verification, TOTP policy, and recovery required actions",
    )

    # Frontend BFF two-step login: a Core token, then a silent (prompt=none) Backend token.
    # Backend authorizes administration from the scope alone, so only backend-admin users may receive it.
    gateway_callback = "https://127.0.0.1:18446/auth/callback"
    gateway_auth = {"Authorization": "Basic " + base64.b64encode(
        f"frontend-gateway:{stack.identity_meta['gateway_secret']}".encode()).decode()}
    core_scopes = {"core.library.read", "core.library.write", "core.favorites.write",
                   "core.registry.read", "core.registry.use", "core.uploads.write"}
    job_scopes = {"backend.jobs.read", "backend.jobs.write"}
    admin_scopes = {"backend.jobs.admin", "backend.admin"}

    def gateway_token(session, scopes, credentials=None):
        code_verifier = secrets.token_urlsafe(48)
        query = {
            "client_id": "frontend-gateway", "response_type": "code", "scope": " ".join(["openid", *sorted(scopes)]),
            "redirect_uri": gateway_callback, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "code_challenge_method": "S256", "code_challenge": b64(hashlib.sha256(code_verifier.encode()).digest()),
        } | ({} if credentials else {"prompt": "none"})
        response, page = session.call(auth + "?" + parse.urlencode(query), (200, 302, 303))
        if credentials and "Location" not in response:
            login = FormParser()
            login.feed(page.decode())
            response, _ = session.call(login.forms["kc-form-login"]["action"], (302, 303), form=credentials)
        result = parse.parse_qs(parse.urlsplit(response["Location"]).query)
        if "code" not in result:
            raise AssertionError(f"frontend-gateway authorization failed: {result.get('error')}")
        issued = plain.json(token_url, headers=gateway_auth, form={
            "grant_type": "authorization_code", "redirect_uri": gateway_callback,
            "code": result["code"][0], "code_verifier": code_verifier,
        })
        header, token_claims = verify_jwt_signature(issued["access_token"], jwks, stack.directory)
        assert header["typ"] == "at+jwt" and token_claims["client_id"] == "frontend-gateway"
        assert token_claims["exp"] - token_claims["iat"] <= 300 and token_claims["jti"]
        return token_claims["aud"], set(token_claims["scope"].split()) - {"openid"}

    for username, secret, granted_admin in (
        ("fixture-user", password, set()),
        ("ops-user", stack.identity_meta["ops_password"], admin_scopes),
    ):
        session = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")), cookies=True)
        audience, scopes = gateway_token(session, {"core-api-audience"} | core_scopes,
                                         {"username": username, "password": secret})
        assert audience == "core-api" and scopes == core_scopes, (audience, scopes)
        audience, scopes = gateway_token(session, {"backend-api-audience"} | job_scopes | admin_scopes)
        assert audience == "backend-api" and scopes == job_scopes | granted_admin, (username, audience, scopes)
    check(True, "frontend-gateway obtains separate Core and Backend tokens; Backend admin scopes require backend-admin")

    # Unenrolled user cannot bypass acr_values=aal2; then enroll real TOTP via CONFIGURE_TOTP required action
    mfa_browser = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")), cookies=True)
    mfa_verifier = secrets.token_urlsafe(48)
    mfa_pkce = {
        "client_id": "core-browser", "response_type": "code", "scope": "openid",
        "redirect_uri": callback, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "acr_values": "aal2", "code_challenge_method": "S256",
        "code_challenge": b64(hashlib.sha256(mfa_verifier.encode()).digest()),
    }
    _, html = mfa_browser.call(auth + "?" + parse.urlencode(mfa_pkce))
    p_deny = FormParser()
    p_deny.feed(html.decode())
    mfa_browser.call(p_deny.forms["kc-form-login"]["action"], 400,
                     form={"username": "mfa-user", "password": stack.identity_meta["mfa_password"]})
    check(True, "Keycloak denies acr_values=aal2 before second-factor enrollment")

    # Enroll TOTP via required action during initial login
    mfa_browser = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")), cookies=True)
    enroll_pkce = {k: v for k, v in mfa_pkce.items() if k != "acr_values"}
    _, html = mfa_browser.call(auth + "?" + parse.urlencode(enroll_pkce))
    p1 = FormParser()
    p1.feed(html.decode())
    hdrs, html = mfa_browser.call(p1.forms["kc-form-login"]["action"], (200, 302, 303),
                                  form={"username": "mfa-user", "password": stack.identity_meta["mfa_password"]})
    if "Location" in hdrs:
        _, html = mfa_browser.call(hdrs["Location"], 200)
    p2 = FormParser()
    p2.feed(html.decode())
    totp_form = p2.forms["kc-totp-settings-form"]
    totp_secret = totp_form["inputs"]["totpSecret"]
    totp_submit = {
        "totp": totp_code(totp_secret),
        "totpSecret": totp_secret,
        "userLabel": "acceptance-totp",
    }
    if "mode" in totp_form["inputs"]:
        totp_submit["mode"] = totp_form["inputs"]["mode"]
    hdrs, _ = mfa_browser.call(totp_form["action"], (302, 303), form=totp_submit)
    mfa_code = parse.parse_qs(parse.urlsplit(hdrs["Location"]).query)["code"][0]
    mfa_tokens = mfa_browser.json(token_url, form={
        "grant_type": "authorization_code", "client_id": "core-browser",
        "redirect_uri": callback, "code": mfa_code, "code_verifier": mfa_verifier,
    })
    _, mfa_id_claims = verify_jwt_signature(mfa_tokens["id_token"], jwks, stack.directory)
    check(mfa_id_claims.get("acr") == "aal1",
          "Keycloak completes real TOTP enrollment required action during initial sign-in")

    # Log out mfa-user, sign in at aal1, then step up to aal2 (wrong OTP rejected, valid OTP upgrades)
    mfa_browser.call(discovery["end_session_endpoint"] + "?" + parse.urlencode({
        "id_token_hint": mfa_tokens["id_token"], "post_logout_redirect_uri": callback,
    }), (302, 303))
    v1 = secrets.token_urlsafe(48)
    _, html = mfa_browser.call(auth + "?" + parse.urlencode({
        "client_id": "core-browser", "response_type": "code", "scope": "openid",
        "redirect_uri": callback, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "code_challenge_method": "S256", "code_challenge": b64(hashlib.sha256(v1.encode()).digest()),
    }))
    p3 = FormParser()
    p3.feed(html.decode())
    hdrs, _ = mfa_browser.call(p3.forms["kc-form-login"]["action"], (302, 303),
                               form={"username": "mfa-user", "password": stack.identity_meta["mfa_password"]})
    aal1_code = parse.parse_qs(parse.urlsplit(hdrs["Location"]).query)["code"][0]
    aal1_tokens = mfa_browser.json(token_url, form={
        "grant_type": "authorization_code", "client_id": "core-browser",
        "redirect_uri": callback, "code": aal1_code, "code_verifier": v1,
    })
    _, aal1_claims = verify_jwt_signature(aal1_tokens["id_token"], jwks, stack.directory)
    assert aal1_claims.get("acr") == "aal1"

    v2 = secrets.token_urlsafe(48)
    _, html = mfa_browser.call(auth + "?" + parse.urlencode({
        "client_id": "core-browser", "response_type": "code", "scope": "openid",
        "redirect_uri": callback, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "acr_values": "aal2", "code_challenge_method": "S256",
        "code_challenge": b64(hashlib.sha256(v2.encode()).digest()),
    }))
    p4 = FormParser()
    p4.feed(html.decode())
    otp_form = p4.forms["kc-otp-login-form"]
    # Wrong OTP code and replayed enrollment TOTP code are both rejected (otpPolicyCodeReusable=false).
    # Space attempts > 1s apart so Keycloak's brute-force quick-login guard does not lock the test user.
    _, bad_html = mfa_browser.call(otp_form["action"], 200,
                                   form=dict(otp_form["inputs"]) | {"otp": "000000"})
    p5 = FormParser()
    p5.feed(bad_html.decode())
    assert "kc-otp-login-form" in p5.forms
    time.sleep(1.2)
    _, replay_html = mfa_browser.call(p5.forms["kc-otp-login-form"]["action"], 200,
                                      form=dict(p5.forms["kc-otp-login-form"]["inputs"]) | {"otp": totp_code(totp_secret)})
    p6 = FormParser()
    p6.feed(replay_html.decode())
    assert "kc-otp-login-form" in p6.forms
    time.sleep(1.2)
    # Next-window valid TOTP code upgrades session to aal2 without re-entering password
    hdrs, stepup_body = mfa_browser.call(
        p6.forms["kc-otp-login-form"]["action"], (200, 302, 303),
        form=dict(p6.forms["kc-otp-login-form"]["inputs"]) | {"otp": totp_code(totp_secret, time.time() + 30)},
    )
    if "Location" not in hdrs:
        err = re.findall(r'kc-feedback-text[^>]*>([^<]+)', stepup_body.decode(errors="replace"))
        raise AssertionError(
            f"Step-up OTP failed: totp_form_inputs={totp_form['inputs']} "
            f"inputs={p6.forms['kc-otp-login-form']['inputs']} err={err} "
            f"kc_logs={podman('logs', '--tail', '25', idp)}"
        )
    stepup_code = parse.parse_qs(parse.urlsplit(hdrs["Location"]).query)["code"][0]
    stepup_tokens = mfa_browser.json(token_url, form={
        "grant_type": "authorization_code", "client_id": "core-browser",
        "redirect_uri": callback, "code": stepup_code, "code_verifier": v2,
    })
    _, stepup_claims = verify_jwt_signature(stepup_tokens["id_token"], jwks, stack.directory)
    check(stepup_claims.get("acr") == "aal2",
          "Keycloak rejects invalid/replayed OTP and upgrades aal1 session to acr=aal2 on step-up")

    # Real recovery-code enrollment, single-use recovery step-up after losing TOTP, and replay denial
    mfa_uid = "f4c1a8b2-9e73-4c11-a05b-2c9d8e4f1a22"
    mfa_user_doc = plain.json(origin + f"/admin/realms/booeluo/users/{mfa_uid}", headers=admin_headers)
    mfa_user_doc["requiredActions"] = ["CONFIGURE_RECOVERY_AUTHN_CODES"]
    plain.call(origin + f"/admin/realms/booeluo/users/{mfa_uid}", 204, method="PUT",
               headers=admin_headers, data=mfa_user_doc)
    plain.call(origin + f"/admin/realms/booeluo/users/{mfa_uid}/logout", 204, headers=admin_headers, data={})

    rec_browser = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")), cookies=True)
    v_rec = secrets.token_urlsafe(48)
    _, html = rec_browser.call(auth + "?" + parse.urlencode({
        "client_id": "core-browser", "response_type": "code", "scope": "openid",
        "redirect_uri": callback, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "code_challenge_method": "S256", "code_challenge": b64(hashlib.sha256(v_rec.encode()).digest()),
    }))
    p_rec1 = FormParser()
    p_rec1.feed(html.decode())
    hdrs, html = rec_browser.call(p_rec1.forms["kc-form-login"]["action"], (200, 302, 303),
                                  form={"username": "mfa-user", "password": stack.identity_meta["mfa_password"]})
    if "Location" in hdrs:
        _, html = rec_browser.call(hdrs["Location"], 200)
    p_rec2 = FormParser()
    p_rec2.feed(html.decode())
    rec_form = p_rec2.forms["kc-recovery-codes-settings-form"]
    recovery_codes = [c for c in re.split(r"##|,|\s+", rec_form["inputs"]["generatedRecoveryAuthnCodes"].strip()) if c]
    assert len(recovery_codes) >= 2
    hdrs, _ = rec_browser.call(rec_form["action"], (302, 303), form={
        "generatedRecoveryAuthnCodes": rec_form["inputs"]["generatedRecoveryAuthnCodes"],
        "generatedAt": rec_form["inputs"]["generatedAt"],
        "userLabel": rec_form["inputs"].get("userLabel", "Recovery codes"),
    })
    assert parse.urlsplit(hdrs["Location"])._replace(query="").geturl() == callback

    # Remove TOTP credential via Admin API (simulating lost authenticator), then step up using recovery code #1
    creds = plain.json(origin + f"/admin/realms/booeluo/users/{mfa_uid}/credentials", headers=admin_headers)
    for cred in creds:
        if cred["type"] == "otp":
            plain.call(origin + f"/admin/realms/booeluo/users/{mfa_uid}/credentials/{cred['id']}",
                       204, method="DELETE", headers=admin_headers)
    v_r1 = secrets.token_urlsafe(48)
    _, html = rec_browser.call(auth + "?" + parse.urlencode({
        "client_id": "core-browser", "response_type": "code", "scope": "openid",
        "redirect_uri": callback, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "acr_values": "aal2", "code_challenge_method": "S256",
        "code_challenge": b64(hashlib.sha256(v_r1.encode()).digest()),
    }))
    p_r1 = FormParser()
    p_r1.feed(html.decode())
    hdrs, _ = rec_browser.call(p_r1.forms["kc-recovery-code-login-form"]["action"], (302, 303),
                               form={"recoveryCodeInput": recovery_codes[0]})
    r1_code = parse.parse_qs(parse.urlsplit(hdrs["Location"]).query)["code"][0]
    r1_tokens = rec_browser.json(token_url, form={
        "grant_type": "authorization_code", "client_id": "core-browser",
        "redirect_uri": callback, "code": r1_code, "code_verifier": v_r1,
    })
    _, r1_claims = verify_jwt_signature(r1_tokens["id_token"], jwks, stack.directory)
    assert r1_claims.get("acr") == "aal2"

    # Log out, sign in at aal1, and verify replaying recovery_codes[0] fails while recovery_codes[1] succeeds
    plain.call(origin + f"/admin/realms/booeluo/users/{mfa_uid}/logout", 204, headers=admin_headers, data={})
    rec_browser2 = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")), cookies=True)
    v_r2 = secrets.token_urlsafe(48)
    _, html = rec_browser2.call(auth + "?" + parse.urlencode({
        "client_id": "core-browser", "response_type": "code", "scope": "openid",
        "redirect_uri": callback, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "acr_values": "aal2", "code_challenge_method": "S256",
        "code_challenge": b64(hashlib.sha256(v_r2.encode()).digest()),
    }))
    p_r2a = FormParser()
    p_r2a.feed(html.decode())
    _, html = rec_browser2.call(p_r2a.forms["kc-form-login"]["action"], 200,
                                form={"username": "mfa-user", "password": stack.identity_meta["mfa_password"]})
    p_r2b = FormParser()
    p_r2b.feed(html.decode())
    _, replay_rec_html = rec_browser2.call(p_r2b.forms["kc-recovery-code-login-form"]["action"], 200,
                                           form={"recoveryCodeInput": recovery_codes[0]})
    p_r2c = FormParser()
    p_r2c.feed(replay_rec_html.decode())
    assert "kc-recovery-code-login-form" in p_r2c.forms
    time.sleep(1.2)
    hdrs, _ = rec_browser2.call(p_r2c.forms["kc-recovery-code-login-form"]["action"], (302, 303),
                                form={"recoveryCodeInput": recovery_codes[1]})
    r2_code = parse.parse_qs(parse.urlsplit(hdrs["Location"]).query)["code"][0]
    r2_tokens = rec_browser2.json(token_url, form={
        "grant_type": "authorization_code", "client_id": "core-browser",
        "redirect_uri": callback, "code": r2_code, "code_verifier": v_r2,
    })
    _, r2_claims = verify_jwt_signature(r2_tokens["id_token"], jwks, stack.directory)
    check(r2_claims.get("acr") == "aal2",
          "Keycloak recovery codes complete aal2 recovery after lost OTP and reject single-use code replay")

    # Authenticated RFC 7662 introspection, RFC 7009 revocation, and RFC 8962 back-channel logout
    api_cb = stack.identity_meta["api_callback"]
    api_secret = stack.identity_meta["api_secret"]
    api_browser = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")), cookies=True)
    v_api = secrets.token_urlsafe(48)
    _, html = api_browser.call(auth + "?" + parse.urlencode({
        "client_id": "core-api-client", "response_type": "code", "scope": "openid core.registry.read",
        "redirect_uri": api_cb, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "code_challenge_method": "S256", "code_challenge": b64(hashlib.sha256(v_api.encode()).digest()),
    }))
    p_api = FormParser()
    p_api.feed(html.decode())
    hdrs, _ = api_browser.call(p_api.forms["kc-form-login"]["action"], (302, 303),
                               form={"username": "fixture-user", "password": password})
    api_code = parse.parse_qs(parse.urlsplit(hdrs["Location"]).query)["code"][0]
    api_tokens = api_browser.json(token_url, form={
        "grant_type": "authorization_code", "client_id": "core-api-client", "client_secret": api_secret,
        "redirect_uri": api_cb, "code": api_code, "code_verifier": v_api,
    })
    introspect_url = discovery["introspection_endpoint"]
    revoke_url = discovery["revocation_endpoint"]
    rs_secret = stack.identity_meta["rs_secret"]
    # Audience isolation: non-audience client (core-api-client) cannot introspect core-api tokens
    wrong_introspect = plain.json(introspect_url, form={
        "client_id": "core-api-client", "client_secret": api_secret, "token": api_tokens["access_token"],
    })
    assert wrong_introspect.get("active") is False
    # Intended resource server (core-api) introspects active token
    active = plain.json(introspect_url, form={
        "client_id": "core-api", "client_secret": rs_secret, "token": api_tokens["access_token"],
    })
    check(active.get("active") is True and active.get("client_id") == "core-api-client",
          "Authenticated RFC 7662 introspection enforces audience isolation and reports active API token")
    # Terminate active user session via Admin API -> triggers RFC 8962 back-channel logout & flips introspection inactive
    plain.call(origin + "/admin/realms/booeluo/users/dbed48ce-ec4d-4ddb-8b22-51f46c638c6d/logout",
               204, headers=admin_headers, data={})
    inactive = plain.json(introspect_url, form={
        "client_id": "core-api", "client_secret": rs_secret, "token": api_tokens["access_token"],
    })
    check(inactive.get("active") is False,
          "Admin session termination immediately deactivates RFC 7662 token introspection")

    def captured_logout_token():
        log_file = sink_out / "requests.log"
        assert log_file.exists()
        raw = log_file.read_text(errors="replace")
        match = re.search(r"logout_token=([A-Za-z0-9_.-]+)", raw)
        assert match, f"waiting for back-channel logout_token (log={raw[-400:]!r})"
        return match.group(1)

    logout_jwt = wait(captured_logout_token)
    _, logout_claims = verify_jwt_signature(logout_jwt, jwks, stack.directory)
    check(
        logout_claims.get("iss") == issuer and logout_claims.get("aud") == "core-api-client"
        and logout_claims.get("sub") == "dbed48ce-ec4d-4ddb-8b22-51f46c638c6d"
        and "http://schemas.openid.net/event/backchannel-logout" in logout_claims.get("events", {})
        and "nonce" not in logout_claims and isinstance(logout_claims.get("sid"), str),
        "Keycloak delivers RS256-signed RFC 8962 back-channel logout_token over verified TLS",
    )

    # Fresh login on core-api-client to verify authenticated RFC 7009 token revocation
    # and client_secret_basic compatibility (used by Frontend OidcBffClient)
    api_browser2 = HTTP(origin, tls_context(stack.auth_ca.with_suffix(".crt")), cookies=True)
    v_rev = secrets.token_urlsafe(48)
    _, html = api_browser2.call(auth + "?" + parse.urlencode({
        "client_id": "core-api-client", "response_type": "code", "scope": "openid core.registry.read",
        "redirect_uri": api_cb, "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "code_challenge_method": "S256", "code_challenge": b64(hashlib.sha256(v_rev.encode()).digest()),
    }))
    p_rev = FormParser()
    p_rev.feed(html.decode())
    hdrs, _ = api_browser2.call(p_rev.forms["kc-form-login"]["action"], (302, 303),
                                form={"username": "fixture-user", "password": password})
    rev_code = parse.parse_qs(parse.urlsplit(hdrs["Location"]).query)["code"][0]
    basic_auth = "Basic " + base64.b64encode(
        f"{parse.quote('core-api-client', safe='')}:{parse.quote(api_secret, safe='')}".encode()
    ).decode("ascii")
    rev_tokens = api_browser2.json(
        token_url,
        headers={"Authorization": basic_auth},
        form={
            "grant_type": "authorization_code",
            "redirect_uri": api_cb, "code": rev_code, "code_verifier": v_rev,
        },
    )
    rev_rotated = plain.json(
        token_url,
        headers={"Authorization": basic_auth},
        form={"grant_type": "refresh_token", "refresh_token": rev_tokens["refresh_token"]},
    )
    assert rev_rotated["refresh_token"] != rev_tokens["refresh_token"]
    plain.call(
        revoke_url, 200,
        headers={"Authorization": basic_auth},
        form={"token": rev_rotated["refresh_token"], "token_type_hint": "refresh_token"},
    )
    plain.json(
        token_url, 400,
        headers={"Authorization": basic_auth},
        form={"grant_type": "refresh_token", "refresh_token": rev_rotated["refresh_token"]},
    )
    rev_inactive = plain.json(introspect_url, form={
        "client_id": "core-api", "client_secret": rs_secret, "token": rev_rotated["access_token"],
    })
    check(rev_inactive.get("active") is False,
          "Authenticated client_secret_basic exchange, refresh rotation, and RFC 7009 revocation deactivate introspection")

    # Verify encrypted Keycloak PostgreSQL backup via pg_dump + GPG (no cleartext persisted)
    db_gpg_home = stack.directory / "db-backup-gpg"
    db_gpg_home.mkdir(mode=0o700)
    db_gpg = ("gpg", "--homedir", str(db_gpg_home), "--batch", "--no-tty")
    try:
        command(*db_gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                "--quick-generate-key", "Keycloak DB Backup", "rsa2048", "default", "1d", stdin=b"\n")
        db_fpr = next(line.split(":")[9] for line in command(*db_gpg, "--with-colons", "--list-keys").splitlines()
                      if line.startswith("fpr:"))
        command(*db_gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                "--quick-add-key", db_fpr, "rsa2048", "encr", "1d", stdin=b"\n")
        dump_sql = subprocess.run(
            ["podman", "exec", db, "pg_dump", "-U", "postgres", "keycloak"],
            capture_output=True, timeout=30, check=True,
        ).stdout
        assert b"PostgreSQL database dump" in dump_sql and b"booeluo" in dump_sql
        enc_dump = subprocess.run(
            [*db_gpg, "--trust-model", "always", "--recipient", db_fpr, "--encrypt"],
            input=dump_sql, capture_output=True, timeout=30, check=True,
        ).stdout
        assert b"PostgreSQL database dump" not in enc_dump and b"booeluo" not in enc_dump
        dec_dump = subprocess.run(
            [*db_gpg, "--pinentry-mode", "error", "--decrypt"],
            input=enc_dump, capture_output=True, timeout=30, check=True,
        ).stdout
        check(dec_dump == dump_sql, "Keycloak PostgreSQL encrypted pg_dump backup omits cleartext and decrypts intact")
    finally:
        subprocess.run(["gpgconf", "--homedir", str(db_gpg_home), "--kill", "gpg-agent"],
                       capture_output=True, check=False)

    stack.hardening(idp, "/bin/bash")
    stack.hardening(db, "/bin/sh")
    check(not json.loads(podman("inspect", db))[0]["HostConfig"]["PortBindings"],
          "PostgreSQL has no host published port")
    check(all(line.split()[1] != "00000000" for line in
              podman("exec", db, "cat", "/proc/net/route").splitlines()[1:]),
          "PostgreSQL internal bridge has no IPv4 default route")
    _, html = browser.call(auth + "?" + parse.urlencode(pkce))
    p_final = FormParser()
    p_final.feed(html.decode())
    redirect, _ = browser.call(p_final.forms["kc-form-login"]["action"], (302, 303),
                               form={"username": "fixture-user", "password": password})
    new_code = parse.parse_qs(parse.urlsplit(redirect["Location"]).query)["code"][0]
    browser.json(token_url, 400, form=form | {"code": new_code, "code_verifier": secrets.token_urlsafe(48)})
    check(True, "Keycloak requires the matching S256 verifier")
    return idp


def quadlet_systemd_acceptance(directory, keycloak_image):
    instance = "security-it-" + secrets.token_hex(3)
    vault_port = port()
    kc_port = port()
    ca_port = port()
    rendered = directory / "quadlets"
    rendered.mkdir(mode=0o700)
    auth = directory / "q-auth"
    db = directory / "q-db"
    vault = directory / "q-vault"
    raft = directory / "q-raft"
    unseal_dir = directory / "q-unseal"
    gpg_home = directory / "q-gpg"
    for folder in (auth, auth / "import", db, db / "data", vault, raft, unseal_dir, gpg_home):
        folder.mkdir(mode=0o700)

    db_ca = create_ca(directory, "q-db-ca")
    auth_ca = create_ca(directory, "q-auth-ca")
    vault_ca = create_ca(directory, "q-vault-ca")
    leaf(db / "server", "security-db", db_ca, "serverAuth", "DNS:security-db")
    leaf(auth / "db-client", "keycloak", db_ca, "clientAuth")
    leaf(auth / "server", "localhost", auth_ca, "serverAuth", "DNS:localhost")
    command("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(auth / "db-client.key"),
            "-outform", "DER", "-out", str(auth / "db-client.der"))
    (auth / "db-client.der").chmod(0o600)
    shutil.copyfile(db_ca.with_suffix(".crt"), auth / "db-ca.crt")
    shutil.copyfile(db_ca.with_suffix(".crt"), db / "client-ca.crt")
    shutil.copyfile(ROOT / "deploy/postgres/pg_hba.conf", db / "pg_hba.conf")
    write(db / "bootstrap-password", secrets.token_urlsafe(32))
    shutil.copyfile(ROOT / "deploy/keycloak/realm.json", auth / "import/booeluo-realm.json")
    kc_origin = f"https://localhost:{kc_port}"
    write(auth / "keycloak.conf",
          (ROOT / "deploy/keycloak/keycloak.conf.example").read_text().replace("https://localhost:18443", kc_origin))

    leaf(vault / "server", "vault", vault_ca, "serverAuth", "IP:127.0.0.1")
    shutil.copyfile(vault_ca.with_suffix(".crt"), vault / "transport-ca.crt")
    leaf(directory / "q-operator", "operator", vault_ca, "clientAuth")
    vault_url = f"https://127.0.0.1:{vault_port}"
    write(vault / "bao.hcl",
          (ROOT / "deploy/openbao/bao.hcl").read_text().replace("https://127.0.0.1:18200", vault_url))

    gpg = ("gpg", "--homedir", str(gpg_home), "--batch", "--no-tty")
    command(*gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--quick-generate-key", "Quadlet Lifecycle Acceptance", "rsa2048", "default", "1d", stdin=b"\n")
    listing = command(*gpg, "--with-colons", "--list-keys")
    fpr = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
    command(*gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--quick-add-key", fpr, "rsa2048", "encr", "1d", stdin=b"\n")
    pub = directory / "q-gpg.pub"
    command(*gpg, "--output", str(pub), "--export", fpr)
    for f in (pub, vault_ca.with_suffix(".crt"), auth_ca.with_suffix(".crt"),
              directory / "q-operator.crt", directory / "q-operator.key"):
        f.chmod(0o600)

    command(
        sys.executable, "-B", str(ROOT / "scripts/render-quadlets.py"),
        "--output", str(rendered), "--instance", instance,
        "--vault-port", str(vault_port), "--keycloak-port", str(kc_port), "--ca-port", str(ca_port),
        "--vault-storage", str(raft),
        "--auth-runtime", str(auth), "--db-runtime", str(db), "--vault-runtime", str(vault),
        "--keycloak-image", keycloak_image,
    )
    config_file = directory / "security.env"
    write(config_file, "\n".join([
        f"SECURITY_INSTANCE={instance}",
        f"SECURITY_VAULT_URL={vault_url}",
        f"SECURITY_VAULT_CA={vault_ca.with_suffix('.crt')}",
        f"SECURITY_VAULT_OPERATOR_CERT={directory / 'q-operator.crt'}",
        f"SECURITY_VAULT_OPERATOR_KEY={directory / 'q-operator.key'}",
        f"SECURITY_UNSEAL_DIR={unseal_dir}",
        f"SECURITY_GPG_HOME={gpg_home}",
        f"SECURITY_GPG_PUBLIC_KEY={pub}",
        f"SECURITY_GPG_FINGERPRINT={fpr}",
        f"SECURITY_OIDC_ISSUER={kc_origin}/realms/booeluo",
        f"SECURITY_OIDC_CA={auth_ca.with_suffix('.crt')}",
        "SECURITY_READY_TIMEOUT=120",
    ]) + "\n")

    env = os.environ.copy()
    for key in list(env):
        if key.startswith("SECURITY_"):
            env.pop(key)
    env["SECURITY_CONFIG"] = str(config_file)

    def ctl(*args, expect=0, custom_env=None):
        proc = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/securityctl.py"), *args],
                              env=custom_env or env, capture_output=True, text=True, timeout=180, check=False)
        if proc.returncode != expect:
            raise AssertionError(f"securityctl {args} exited {proc.returncode}: {proc.stdout}\n{proc.stderr}")
        return proc.stdout

    def make_target(target, expect=0):
        proc = subprocess.run(["make", "-C", str(ROOT), "--no-print-directory", target],
                              env=env, capture_output=True, text=True, timeout=180, check=False)
        if proc.returncode != expect:
            raise AssertionError(f"make {target} exited {proc.returncode}: {proc.stdout}\n{proc.stderr}")
        return proc.stdout

    # Verify SECURITY_CONFIG rejects shell injection, unknown keys, unsafe modes, and symlinks
    for bad_name, bad_body, bad_mode in (
        ("bad-shell.env", "SECURITY_INSTANCE=$(id)\n", 0o600),
        ("bad-key.env", "UNSUPPORTED_KEY=value\n", 0o600),
        ("bad-mode.env", f"SECURITY_INSTANCE={instance}\n", 0o666),
    ):
        bad_path = directory / bad_name
        bad_path.write_text(bad_body, encoding="utf-8")
        bad_path.chmod(bad_mode)
        ctl("status", expect=1, custom_env=env | {"SECURITY_CONFIG": str(bad_path)})
    bad_link = directory / "bad-link.env"
    bad_link.symlink_to(config_file)
    ctl("status", expect=1, custom_env=env | {"SECURITY_CONFIG": str(bad_link)})

    # Verify foreign Quadlet destination protection
    foreign_instance = "security-foreign-" + secrets.token_hex(3)
    unit_root = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "containers/systemd"
    unit_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    foreign_dest = unit_root / foreign_instance
    foreign_dest.mkdir(mode=0o700)
    try:
        ctl("install-quadlets", "--instance", foreign_instance, "--from", str(rendered), expect=1)
    finally:
        foreign_dest.rmdir()
    check(True, "SECURITY_CONFIG validation and foreign Quadlet destination protection fail closed")

    try:
        ctl("install-quadlets", "--from", str(rendered))
        make_target("up")
        # Repeated make up is idempotent and preserves cluster identity
        make_target("up")
        status_out = make_target("status")
        check("OpenBao:" in status_out and "Keycloak:" in status_out and "Aggregate: ready" in status_out,
              "Isolated Quadlet installation starts cleanly via make up/status and reports component and aggregate readiness")
        status_json = json.loads(ctl("status", "--json"))
        check(
            status_json["schema_version"] == 1
            and status_json["transport_mode"] == "native_tls"
            and status_json["aggregate"] == "ready"
            and status_json["components"]["openbao"]["liveness"] == "up"
            and status_json["components"]["openbao"]["capabilities"]["secrets"] == "ready"
            and status_json["components"]["keycloak"]["liveness"] == "up"
            and status_json["components"]["keycloak"]["capabilities"]["oidc"] == "ready",
            "Machine-readable status --json reports separated liveness and capability readiness",
        )

        # Verify explicit_proxy transport mode separately from native_tls and enforce fail-closed no-bypass
        for bad_transport in (
            {"SECURITY_TRANSPORT_MODE": "native_tls", "SECURITY_EXPLICIT_PROXY_URL": "http://127.0.0.1:15001"},
            {"SECURITY_TRANSPORT_MODE": "explicit_proxy"},
            {"SECURITY_TRANSPORT_MODE": "explicit_proxy", "SECURITY_EXPLICIT_PROXY_URL": "http://proxy.example.invalid:8080"},
        ):
            ctl("status", "--json", expect=1, custom_env=env | bad_transport)
        proxy = ConnectProxy()
        try:
            proxy_env = env | {
                "SECURITY_TRANSPORT_MODE": "explicit_proxy",
                "SECURITY_EXPLICIT_PROXY_URL": proxy.url,
            }
            proxied_status = json.loads(ctl("status", "--json", custom_env=proxy_env))
            assert proxied_status["transport_mode"] == "explicit_proxy"
            assert proxied_status["aggregate"] == "ready"
            assert proxy.requests >= 2
        finally:
            proxy.stop()
        # Stopping the explicit proxy must fail closed with zero automatic direct bypass
        bypass_out = ctl("status", "--json", expect=1, custom_env=env | {
            "SECURITY_TRANSPORT_MODE": "explicit_proxy",
            "SECURITY_EXPLICIT_PROXY_URL": proxy.url,
        })
        bypass_doc = json.loads(bypass_out)
        check(
            bypass_doc["aggregate"] == "degraded"
            and bypass_doc["components"]["openbao"]["ready"] is False
            and bypass_doc["components"]["keycloak"]["ready"] is False
            and bypass_doc["components"]["openbao"]["liveness"] == "up"
            and bypass_doc["components"]["keycloak"]["liveness"] == "up",
            "Explicit proxy mode verifies end-to-end TLS/mTLS and fails closed without direct bypass when proxy stops",
        )
        logs_out = make_target("logs")
        check(bool(logs_out.strip()), "make logs returns journalctl output for isolated instance")

        # Verify actual systemd-launched Quadlet containers enforce mandatory runtime hardening
        for component, shell in (("openbao", "/bin/sh"), ("db", "/bin/sh"), ("keycloak", "/bin/bash")):
            cname = f"systemd-{instance}-{component}"
            inspected = json.loads(podman("inspect", cname))[0]
            hc = inspected["HostConfig"]
            assert hc["ReadonlyRootfs"] and not hc["Privileged"] and hc["Memory"] > 0
            assert hc["PidsLimit"] > 0 and hc["CpuQuota"] > 0
            assert all(binding["HostIp"] == "127.0.0.1"
                       for bindings in (hc["PortBindings"] or {}).values() for binding in bindings)
            if component == "db":
                assert not hc["PortBindings"]
            assert all(not mount["Source"].endswith(".sock") and not mount["Destination"].endswith(".sock")
                       for mount in inspected["Mounts"])
            proc_status = podman("exec", cname, shell, "-c", "cat /proc/1/status")
            fields = dict(line.split(":", 1) for line in proc_status.splitlines() if ":" in line)
            assert (fields["Uid"].split()[0] != "0" and int(fields["CapEff"], 16) == 0
                    and fields["NoNewPrivs"].strip() == "1" and fields["Seccomp"].strip() == "2")
        check(True, "Systemd-launched Quadlet containers enforce read-only root, no-caps, NNP, seccomp, limits, and loopback bindings")

        cluster_before = json.loads((unseal_dir / "instance.json").read_text())["cluster_id"]
        make_target("down")
        make_target("up")
        make_target("restart")
        cluster_after = json.loads((unseal_dir / "instance.json").read_text())["cluster_id"]
        check(cluster_before == cluster_after,
              "Repeated make down/up/restart cycles preserve persistent OpenBao Raft cluster identity")

        # Independent component outage and recovery under systemd --user
        command("systemctl", "--user", "stop", f"{instance}-openbao.service")
        degraded = make_target("status", expect=2)
        check("OpenBao: unit=inactive" in degraded and "Keycloak: unit=active" in degraded
              and "Aggregate: degraded" in degraded,
              "OpenBao outage leaves Keycloak running and status reports component-level degradation")
        command("systemctl", "--user", "start", f"{instance}-openbao.service")
        make_target("unseal")
        recovered = make_target("status")
        check("Aggregate: ready" in recovered,
              "OpenBao recovers independently via make unseal without restarting Keycloak")

        command("systemctl", "--user", "stop", f"{instance}-keycloak.service")
        degraded_kc = make_target("status", expect=2)
        check("OpenBao: unit=active" in degraded_kc and "sealed=False" in degraded_kc
              and "Keycloak: unit=inactive" in degraded_kc,
              "Keycloak outage leaves OpenBao running and unsealed")
        command("systemctl", "--user", "start", f"{instance}-keycloak.service")
        wait(lambda: ctl("status", "--json"))
        kc_recovered = json.loads(ctl("status", "--json"))
        check(
            kc_recovered["aggregate"] == "ready"
            and kc_recovered["components"]["openbao"]["sealed"] is False
            and json.loads((unseal_dir / "instance.json").read_text())["cluster_id"] == cluster_before,
            "Keycloak recovers independently without resealing OpenBao or changing Raft cluster identity",
        )
    finally:
        subprocess.run([sys.executable, "-B", str(ROOT / "scripts/securityctl.py"), "uninstall-quadlets"],
                       env=env, capture_output=True, timeout=60, check=False)
        for net in (f"systemd-{instance}-identity", f"systemd-{instance}-vault"):
            subprocess.run(["podman", "network", "rm", "-f", net], capture_output=True, check=False)
        subprocess.run(["gpgconf", "--homedir", str(gpg_home), "--kill", "gpg-agent"],
                       capture_output=True, check=False)


def lifecycle_acceptance(stack, keycloak_image=None):
    sys.path.insert(0, str(ROOT / "scripts"))
    import securityctl

    name, clients, url, ca = stack.vault()
    wait(lambda: clients["operator"].json("/v1/sys/health", 501))
    directory = stack.directory / "unseal"
    directory.mkdir(mode=0o700)
    gpg_home = stack.directory / "gpg"
    gpg_home.mkdir(mode=0o700)
    gpg = ("gpg", "--homedir", str(gpg_home), "--batch", "--no-tty")
    command(*gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--quick-generate-key", "Disposable Security Acceptance", "rsa2048", "default", "1d",
            stdin=b"\n")
    listing = command(*gpg, "--with-colons", "--list-keys")
    fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
    command(*gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--quick-add-key", fingerprint, "rsa2048", "encr", "1d", stdin=b"\n")
    public = stack.directory / "gpg.pub"
    command(*gpg, "--output", str(public), "--export", fingerprint)
    public.chmod(0o600)
    ca.chmod(0o600)
    cert = stack.directory / "operator.crt"
    cert.chmod(0o600)
    env = {
        "SECURITY_VAULT_URL": url, "SECURITY_VAULT_CA": str(ca),
        "SECURITY_VAULT_OPERATOR_CERT": str(cert),
        "SECURITY_VAULT_OPERATOR_KEY": str(stack.directory / "operator.key"),
        "SECURITY_UNSEAL_DIR": str(directory), "SECURITY_GPG_HOME": str(gpg_home),
        "SECURITY_GPG_PUBLIC_KEY": str(public), "SECURITY_GPG_FINGERPRINT": fingerprint,
    }

    def bootstrap():
        with securityctl.locked(directory):
            securityctl.ensure_vault(directory, securityctl.Vault(), bootstrap=True)

    def expect_failure(action, expected):
        try:
            action()
        except (securityctl.Failure, OSError, ValueError) as exc:
            if expected not in str(exc):
                raise
        else:
            raise AssertionError(f"expected failure: {expected}")

    locked_gpg_home = stack.directory / "gpg-passphrase"
    locked_gpg_home.mkdir(mode=0o700)
    try:
        with patch.dict(os.environ, env):
            with ThreadPoolExecutor(2) as workers:
                list(workers.map(lambda _: bootstrap(), range(2)))
            check(True, "Lifecycle concurrent first bootstrap and repeated startup")
            shares = directory / "shares.json"
            original = shares.read_text()
            state = json.loads((directory / "instance.json").read_text())
            check(all(len(base64.b64decode(item, validate=True)) > 100 for item in json.loads(original))
                  and shares.stat().st_mode & 0o777 == 0o600
                  and state["bootstrap_complete"], "Lifecycle persisted only encrypted Shamir shares")
            check(clients["operator"].json("/v1/sys/health")["cluster_id"] == state["cluster_id"],
                  "Lifecycle records the actual OpenBao cluster ID")
            stack.stop(name)
            podman("start", name)
            wait(lambda: clients["operator"].json("/v1/sys/health", 503))
            shares.rename(directory / "withheld.json")
            expect_failure(bootstrap, "without complete local state")
            (directory / "withheld.json").rename(shares)
            shares.chmod(0o644)
            expect_failure(bootstrap, "owner-only")
            shares.chmod(0o600)
            jsonfile(shares, ["YQ=="] * 3)
            expect_failure(bootstrap, "encrypted shares differ")
            write(shares, original)
            jsonfile(directory / "bootstrap-pending.json", {"pending": True})
            instance = directory / "instance.json"
            instance.rename(directory / "withheld.json")
            expect_failure(bootstrap, "interrupted OpenBao bootstrap")
            (directory / "withheld.json").rename(instance)
            check(clients["operator"].json("/v1/sys/health", 503)["sealed"],
                  "Lifecycle fails closed on missing, invalid, unsafe or interrupted state")
            assert securityctl.Vault().health()["sealed"]
            failed = subprocess.run((sys.executable, "-B", str(ROOT / "scripts/securityctl.py"), "status"),
                                    capture_output=True, timeout=15, check=False)
            check(failed.returncode == 1 and b"sealed=True" in failed.stdout,
                  "Lifecycle status reports sealed state and exits nonzero")

            # Cold-agent verification: kill gpg-agent, then test missing tmpfs home, passphrase-locked key, and unattended tmpfs key
            command("gpgconf", "--homedir", str(gpg_home), "--kill", "gpg-agent")
            with patch.dict(os.environ, {"SECURITY_GPG_HOME": str(stack.directory / "missing-gpg-after-reboot")}):
                expect_failure(lambda: securityctl.GPG(), "cold host restarts clear tmpfs")
            locked_gpg = ("gpg", "--homedir", str(locked_gpg_home), "--batch", "--no-tty")
            pw = secrets.token_urlsafe(24).encode() + b"\n"
            command(*locked_gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                    "--quick-generate-key", "Locked Acceptance Key", "rsa2048", "default", "1d", stdin=pw)
            locked_list = command(*locked_gpg, "--with-colons", "--list-keys")
            locked_fpr = next(line.split(":")[9] for line in locked_list.splitlines() if line.startswith("fpr:"))
            command(*locked_gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                    "--quick-add-key", locked_fpr, "rsa2048", "encr", "1d", stdin=pw)
            locked_pub = stack.directory / "locked-gpg.pub"
            command(*locked_gpg, "--output", str(locked_pub), "--export", locked_fpr)
            locked_pub.chmod(0o600)
            command("gpgconf", "--homedir", str(locked_gpg_home), "--kill", "gpg-agent")
            with patch.dict(os.environ, {"SECURITY_GPG_HOME": str(locked_gpg_home),
                                         "SECURITY_GPG_PUBLIC_KEY": str(locked_pub),
                                         "SECURITY_GPG_FINGERPRINT": locked_fpr}):
                expect_failure(lambda: securityctl.GPG().preflight(), "requires interactive unlock")
            check(True, "Cold-restart GPG check reports missing tmpfs key-provider and locked passphrase keys explicitly")

            # Strict tmpfs mode covers both the GPG home and the plaintext passphrase file.
            passphrase = stack.directory / "gpg-passphrase-file"
            write(passphrase, secrets.token_urlsafe(24))
            real_run = securityctl.run
            with patch.dict(os.environ, {"SECURITY_GPG_REQUIRE_TMPFS": "1",
                                         "SECURITY_GPG_PASSPHRASE_FILE": str(passphrase)}):
                assert securityctl.GPG().passphrase_file == passphrase
                for persistent, expected in ((gpg_home, "GPG home must be on tmpfs"),
                                             (passphrase, "passphrase file must be on tmpfs")):
                    def on_disk(*argv, _path=str(persistent), **kwargs):
                        if argv[0] == "findmnt" and _path in argv:
                            return b"ext4\n"
                        return real_run(*argv, **kwargs)
                    with patch.object(securityctl, "run", on_disk):
                        expect_failure(lambda: securityctl.GPG(), expected)
            check(True, "Strict tmpfs mode rejects a persistent GPG home or passphrase file")

            output = command(sys.executable, "-B", str(ROOT / "scripts/securityctl.py"), "unseal")
            check("unsealed and instance verified" in output and
                  clients["operator"].json("/v1/sys/health")["cluster_id"] == state["cluster_id"],
                  "Lifecycle CLI unseals after cold gpg-agent kill and preserves cluster identity")

            # Encrypted OpenBao Raft snapshot backup (operator cert, no root) and verified restore to fresh instance
            backup_sentinel = "raft-backup-" + secrets.token_hex(12)
            op_tok = clients["operator"].json("/v1/auth/cert/login",
                                              data={"name": "security-operator"})["auth"]["client_token"]
            clients["operator"].json("/v1/kv/data/provider-example",
                                     data={"data": {"credential": backup_sentinel}}, token=op_tok)
            _, snap_bytes = clients["operator"].call("/v1/sys/storage/raft/snapshot", 200, token=op_tok)
            clients["operator"].json("/v1/auth/token/revoke-self", 204, data={}, token=op_tok)
            assert len(snap_bytes) > 100
            enc_snap = subprocess.run(
                [*gpg, "--trust-model", "always", "--recipient", fingerprint, "--encrypt"],
                input=snap_bytes, capture_output=True, timeout=30, check=True,
            ).stdout
            snap_file = stack.directory / "raft-snapshot.gpg"
            snap_file.write_bytes(enc_snap)
            snap_file.chmod(0o600)
            assert backup_sentinel.encode() not in enc_snap

            restored_name, restored_clients, restored_url, restored_ca = stack.vault(
                "restored", reuse_ca=stack.directory / "vault-transport"
            )
            restored_ca.chmod(0o600)
            restored_op_cert = stack.directory / "restored/operator.crt"
            restored_op_cert.chmod(0o600)
            wait(lambda: restored_clients["operator"].json("/v1/sys/health", 501))
            tmp_init = restored_clients["operator"].json("/v1/sys/init",
                                                         data={"secret_shares": 1, "secret_threshold": 1})
            restored_clients["operator"].json("/v1/sys/unseal", data={"key": tmp_init["keys_base64"][0]})
            wait(lambda: restored_clients["operator"].json("/v1/sys/health"))
            clear_snap = subprocess.run(
                [*gpg, "--pinentry-mode", "error", "--decrypt"],
                input=snap_file.read_bytes(), capture_output=True, timeout=30, check=True,
            ).stdout
            restore_req = request.Request(
                restored_url + "/v1/sys/storage/raft/snapshot-force",
                data=clear_snap,
                headers={"X-Vault-Token": tmp_init["root_token"], "Content-Type": "application/octet-stream"},
                method="POST",
            )
            try:
                with restored_clients["operator"].http.open(restore_req, timeout=30) as resp:
                    assert resp.status == 204
            except error.HTTPError as exc:
                raise AssertionError(
                    f"snapshot-force failed HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')}"
                ) from exc
            stack.stop(restored_name)
            podman("start", restored_name)
            orig_op_on_restored = HTTP(restored_url, tls_context(restored_ca, stack.directory / "operator"))
            wait(lambda: orig_op_on_restored.json("/v1/sys/health", 503))
            with patch.dict(os.environ, {"SECURITY_VAULT_URL": restored_url,
                                         "SECURITY_VAULT_CA": str(restored_ca)}):
                securityctl.unseal(securityctl.Vault(), securityctl.GPG(), json.loads(original))
            wait(lambda: orig_op_on_restored.json("/v1/sys/health"))
            restored_health = orig_op_on_restored.json("/v1/sys/health")
            restored_op_tok = orig_op_on_restored.json("/v1/auth/cert/login",
                                                       data={"name": "security-operator"})["auth"]["client_token"]
            meta = orig_op_on_restored.json("/v1/kv/metadata/provider-example", token=restored_op_tok)["data"]
            orig_op_on_restored.json("/v1/sys/mounts", 403, token=tmp_init["root_token"])
            check(restored_health["cluster_id"] == state["cluster_id"] and meta["current_version"] == 1,
                  "Encrypted OpenBao Raft snapshot restores cluster identity, operator auth, and KV metadata onto a fresh instance")

            _, empty_clients, empty_url, empty_ca = stack.vault("replacement")
            empty_ca.chmod(0o600)
            with patch.dict(os.environ, {"SECURITY_VAULT_URL": empty_url,
                                        "SECURITY_VAULT_CA": str(empty_ca),
                                        "SECURITY_VAULT_OPERATOR_CERT": str(stack.directory / "replacement/operator.crt"),
                                        "SECURITY_VAULT_OPERATOR_KEY": str(stack.directory / "replacement/operator.key")}):
                (stack.directory / "replacement/operator.crt").chmod(0o600)
                wait(lambda: empty_clients["operator"].json("/v1/sys/health", 501))
                expect_failure(bootstrap, "local state exists")
                check(not empty_clients["operator"].json("/v1/sys/health", 501)["initialized"],
                      "Lifecycle never reinitializes missing storage with existing state")

            # Verify scoped workload secret_paths validation rejects wildcards, traversal, and cross-role overlap
            good_wl = stack.directory / "wl-good.json"
            jsonfile(good_wl, {"workloads": [
                {"name": "backend-provider-reader", "uri_san": "spiffe://security.example.internal/workload/backend",
                 "ca_file": str(ca), "secret_paths": ["providers/p1", "providers/p2"]},
                {"name": "frontend", "uri_san": "spiffe://security.example.internal/workload/frontend",
                 "ca_file": str(ca), "secret_paths": ["frontend-meta"]},
            ]})
            with patch.dict(os.environ, {"SECURITY_VAULT_WORKLOADS": str(good_wl)}):
                parsed_wl = securityctl.configured_workloads()
                assert parsed_wl[0][0]["secret_paths"] == ["providers/p1", "providers/p2"]
            for bad_name, bad_payload in (
                ("wl-wild.json", {"workloads": [
                    {"name": "backend", "uri_san": "spiffe://security.example.internal/workload/backend",
                     "ca_file": str(ca), "secret_paths": ["providers/*"]},
                ]}),
                ("wl-trav.json", {"workloads": [
                    {"name": "backend", "uri_san": "spiffe://security.example.internal/workload/backend",
                     "ca_file": str(ca), "secret_paths": ["../escape"]},
                ]}),
                ("wl-overlap.json", {"workloads": [
                    {"name": "backend", "uri_san": "spiffe://security.example.internal/workload/backend",
                     "ca_file": str(ca), "secret_paths": ["providers/shared"]},
                    {"name": "frontend", "uri_san": "spiffe://security.example.internal/workload/frontend",
                     "ca_file": str(ca), "secret_paths": ["providers/shared"]},
                ]}),
            ):
                bad_path = stack.directory / bad_name
                jsonfile(bad_path, bad_payload)
                with patch.dict(os.environ, {"SECURITY_VAULT_WORKLOADS": str(bad_path)}):
                    expect_failure(securityctl.configured_workloads, "secret_paths")
            check(True, "Workload secret_paths validation enforces exact non-overlapping paths without wildcards or traversal")

            # Live containerized Gate G02: legacy providers/default -> opted-in providers/+ upgrade with reader/writer isolation
            g02_name, g02_clients, g02_url, g02_ca = stack.vault("g02")
            g02_ca.chmod(0o600)
            g02_op_cert = stack.directory / "g02/operator.crt"
            g02_op_cert.chmod(0o600)
            wait(lambda: g02_clients["operator"].json("/v1/sys/health", 501))
            g02_dir = stack.directory / "g02-unseal"
            g02_dir.mkdir(mode=0o700)
            g02_ca_base = stack.directory / "g02/vault-transport"
            leaf(stack.directory / "g02/reader", "backend-reader", g02_ca_base, "clientAuth",
                 "URI:spiffe://security.example.internal/workload/backend")
            leaf(stack.directory / "g02/writer", "backend-writer", g02_ca_base, "clientAuth",
                 "URI:spiffe://security.example.internal/workload/backend-writer")
            g02_wl = stack.directory / "g02-workloads.json"
            def write_g02_wl(paths, reader_san="spiffe://security.example.internal/workload/backend"):
                jsonfile(g02_wl, {"workloads": [
                    {"name": "backend-provider-reader", "uri_san": reader_san, "ca_file": str(g02_ca),
                     "access": "read", "secret_paths": paths, "token_ttl": 900, "token_max_ttl": 1800},
                    {"name": "backend-credential-writer", "uri_san": "spiffe://security.example.internal/workload/backend-writer",
                     "ca_file": str(g02_ca), "access": "write_only", "secret_paths": paths,
                     "token_ttl": 900, "token_max_ttl": 1800},
                ]})
            write_g02_wl(["providers/default"])
            g02_env = env | {
                "SECURITY_VAULT_URL": g02_url, "SECURITY_VAULT_CA": str(g02_ca),
                "SECURITY_VAULT_OPERATOR_CERT": str(g02_op_cert),
                "SECURITY_VAULT_OPERATOR_KEY": str(stack.directory / "g02/operator.key"),
                "SECURITY_VAULT_WORKLOADS": str(g02_wl), "SECURITY_UNSEAL_DIR": str(g02_dir),
            }
            with patch.dict(os.environ, g02_env):
                with securityctl.locked(g02_dir):
                    securityctl.ensure_vault(g02_dir, securityctl.Vault(), bootstrap=True)
                g02_cid = g02_clients["operator"].json("/v1/sys/health")["cluster_id"]
                g02_writer = HTTP(g02_url, tls_context(g02_ca, stack.directory / "g02/writer"))
                g02_reader = HTTP(g02_url, tls_context(g02_ca, stack.directory / "g02/reader"))
                w_tok = g02_writer.json("/v1/auth/cert/login", data={"name": "backend-credential-writer"})["auth"]["client_token"]
                g02_writer.json("/v1/kv/data/providers/default", data={"data": {"api_key": "g02-legacy"}}, token=w_tok)
                g02_writer.json("/v1/kv/data/providers/default", 403, token=w_tok)
                g02_writer.json("/v1/kv/data/providers/conn_7_abc", 403, data={"data": {"api_key": "denied"}}, token=w_tok)
                write_g02_wl(["providers/+"])
                with patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "0"}):
                    expect_failure(lambda: securityctl.ensure_vault(g02_dir, securityctl.Vault(), bootstrap=False),
                                   "workload roles changed")
                write_g02_wl(["providers/+"], reader_san="spiffe://security.example.internal/workload/attacker")
                with patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
                    expect_failure(lambda: securityctl.ensure_vault(g02_dir, securityctl.Vault(), bootstrap=False),
                                   "workload roles changed")
                write_g02_wl(["providers/+"])
                with patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
                    securityctl.ensure_vault(g02_dir, securityctl.Vault(), bootstrap=False)
                    securityctl.ensure_vault(g02_dir, securityctl.Vault(), bootstrap=False)
                assert g02_clients["operator"].json("/v1/sys/health")["cluster_id"] == g02_cid
                w_tok2 = g02_writer.json("/v1/auth/cert/login", data={"name": "backend-credential-writer"})["auth"]["client_token"]
                r_tok = g02_reader.json("/v1/auth/cert/login", data={"name": "backend-provider-reader"})["auth"]["client_token"]
                assert g02_reader.json("/v1/kv/data/providers/default?version=1", token=r_tok)["data"]["data"]["api_key"] == "g02-legacy"
                g02_writer.json("/v1/kv/data/providers/conn_7_abc", data={"options": {"cas": 0}, "data": {"api_key": "owned-v1"}}, token=w_tok2)
                g02_writer.json("/v1/kv/data/providers/conn_7_abc", 403, token=w_tok2)
                g02_writer.json("/v1/kv/data/providers/conn_7_abc/nested", 403, data={"data": {"api_key": "x"}}, token=w_tok2)
                g02_writer.json("/v1/kv/data/other/secret", 403, data={"data": {"api_key": "x"}}, token=w_tok2)
                assert g02_reader.json("/v1/kv/data/providers/conn_7_abc?version=1", token=r_tok)["data"]["data"]["api_key"] == "owned-v1"
                g02_reader.json("/v1/kv/data/providers/conn_7_abc", 403, data={"data": {"api_key": "forged"}}, token=r_tok)
                g02_reader.json("/v1/kv/metadata/providers/conn_7_abc", 403, token=r_tok)
                g02_reader.json("/v1/kv/data/providers/conn_7_abc/nested", 403, token=r_tok)
                check(True, "OpenBao opted-in providers/default -> providers/+ upgrade preserves cluster/data and enforces reader/writer isolation")
        if keycloak_image:
            quadlet_dir = stack.directory / "quadlet-live"
            quadlet_dir.mkdir(mode=0o700)
            quadlet_systemd_acceptance(quadlet_dir, keycloak_image)
    finally:
        command("gpgconf", "--homedir", str(gpg_home), "--kill", "gpg-agent")
        command("gpgconf", "--homedir", str(locked_gpg_home), "--kill", "gpg-agent")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tmpdir", type=Path, required=True, help="fixture parent on tmpfs")
    parser.add_argument("--keycloak-image", help="local optimized image ID from the pinned Containerfile")
    parser.add_argument("--only", choices=["vault", "identity", "lifecycle"], help="run just one independent test")
    args = parser.parse_args()
    if args.only not in {"vault", "lifecycle"} and not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", args.keycloak_image or ""):
        parser.error("an exact local Keycloak image ID is required")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if command("findmnt", "--target", str(args.tmpdir), "--noheadings", "--output", "FSTYPE") != "tmpfs":
        parser.error("fixture parent must already be on tmpfs")
    for var in ("CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST"):
        if os.getenv(var):
            parser.error(f"unset {var} to ensure fixtures run locally")
    if podman("info", "--format", "{{.Host.Security.Rootless}}") != "true" or os.geteuid() == 0:
        parser.error("must use local Rootless Podman as an unprivileged user")
    print(podman("version", "--format", "{{.Client.Version}}"), flush=True)
    with tempfile.TemporaryDirectory(prefix="security-acceptance-", dir=args.tmpdir) as directory:
        stack = Stack(Path(directory), args.keycloak_image)
        try:
            if args.only == "lifecycle":
                lifecycle_acceptance(stack, args.keycloak_image)
                return
            vault = vault_acceptance(stack) if args.only != "identity" else None
            idp = identity_acceptance(stack) if args.only != "vault" else None
            if vault and idp:
                print(podman("stats", "--no-stream", "--format",
                             "{{.Name}}: CPU={{.CPU}} memory={{.MemUsage}} PIDs={{.PIDS}}",
                             *stack.containers), flush=True)
                stack.stop(vault)
                assert podman("inspect", "--format", "{{.State.Running}}", idp) == "true"
                check(True, "OpenBao stop does not stop Keycloak")
                podman("start", vault)
                stack.stop(idp)
                assert podman("inspect", "--format", "{{.State.Running}}", vault) == "true"
                check(True, "Keycloak stop does not stop OpenBao")
            if args.only is None:
                fixture = Path(directory) / "lifecycle"
                fixture.mkdir(mode=0o700)
                lifecycle_stack = Stack(fixture, None)
                try:
                    lifecycle_acceptance(lifecycle_stack, args.keycloak_image)
                finally:
                    lifecycle_stack.close()
        except Exception:
            for name in stack.containers:
                state = podman("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name)
                print(f"Fixture {name}: {state}", flush=True)
            raise
        finally:
            stack.close()


if __name__ == "__main__":
    main()
