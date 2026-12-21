#!/usr/bin/env python3
"""Live acceptance against disposable Rootless Podman containers."""
import argparse
import base64
import configparser
import hashlib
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
import subprocess
import sys
import tempfile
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

    def vault(self, instance=None):
        directory = self.directory
        if instance:
            directory /= instance
            directory.mkdir(mode=0o700)
        runtime = directory / "vault"
        runtime.mkdir(mode=0o700)
        state = directory / "raft"
        state.mkdir(mode=0o700)
        vault_ca = create_ca(self.directory, "vault-transport")
        leaf(runtime / "server", "vault", vault_ca, "serverAuth", "IP:127.0.0.1")
        shutil.copyfile(vault_ca.with_suffix(".crt"), runtime / "transport-ca.crt")
        for name in ("operator", "worker", "other"):
            leaf(directory / name, name, vault_ca, "clientAuth")
        host_port = port()
        url = f"https://127.0.0.1:{host_port}"
        hcl = (ROOT / "deploy/openbao/bao.hcl").read_text().replace("https://127.0.0.1:18200", url)
        write(runtime / "bao.hcl", hcl)
        self.entry_args = {"openbao": ["server", "-config=/run/security/bao.hcl"]}
        name = self.start("openbao", self.network("vault" if not instance else instance),
                          "--entrypoint", "/usr/bin/bao",
                          "--volume", f"{runtime}:/run/security:ro,Z",
                          "--volume", f"{state}:/bao/state:rw,Z", publish=f"{host_port}:8200", instance=instance)
        clients = {who: HTTP(url, tls_context(vault_ca.with_suffix(".crt"), directory / who))
                   for who in ("operator", "worker", "other")}
        return name, clients, url, vault_ca.with_suffix(".crt")

    def identity(self, callback=None, bridge=None):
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
        shutil.copyfile(ROOT / "deploy/postgres/pg_hba.conf", db / "pg_hba.conf")
        write(db / "bootstrap-password", secrets.token_urlsafe(32))
        host_port = port()
        origin = f"https://localhost:{host_port}"
        if callback is None:
            callback = f"https://localhost:{port()}/core/auth/callback"
        password = secrets.token_urlsafe(32)
        realm = json.loads((ROOT / "deploy/keycloak/realm.json").read_text())
        realm["clients"][0]["redirectUris"] = [callback]
        realm["clients"][0]["attributes"]["post.logout.redirect.uris"] = callback
        realm["users"] = [{"id": "dbed48ce-ec4d-4ddb-8b22-51f46c638c6d",
                           "username": "fixture-user", "enabled": True,
                           "firstName": "Fixture", "lastName": "User", "email": "fixture@example.invalid",
                           "emailVerified": True, "credentials": [{"type": "password", "value": password}]}]
        jsonfile(auth / "import/booeluo-realm.json", realm)
        config = (ROOT / "deploy/keycloak/keycloak.conf.example").read_text()
        write(auth / "keycloak.conf", config.replace("https://localhost:18443", origin))
        self.entry_args = {
            "db": self.unit("db")["Exec"].split(),
            "keycloak": self.unit("keycloak")["Exec"].split(),
        }
        network = self.network("identity")
        init = ROOT / "deploy/postgres/init-keycloak.sql"
        dbname = self.start("db", network, "--network-alias", "security-db",
                            "--env", "POSTGRES_PASSWORD_FILE=/run/security/bootstrap-password",
                            "--env", "POSTGRES_INITDB_ARGS=--auth-local=peer --auth-host=scram-sha-256",
                            "--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                            "--volume", f"{db}:/run/security:ro,Z", "--volume", f"{dbdata}:/var/lib/postgresql/data:rw,Z",
                            "--volume", f"{init}:/docker-entrypoint-initdb.d/10-keycloak.sql:ro")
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


def peer_handshake(stack, client_keypair, app_ca, server_name="127.0.0.1"):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(stack.directory / "vault/server.crt", stack.directory / "vault/server.key")
    server.load_verify_locations(cafile=str(app_ca))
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
    operator, worker, other = (clients[key] for key in ("operator", "worker", "other"))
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
    for cert, policy in (("worker", "backend-example"), ("other", "other")):
        setup("auth/cert/certs/" + cert, {
            "certificate": (stack.directory / f"{cert}.crt").read_text(),
            "token_policies": [policy], "token_ttl": "1m", "token_max_ttl": "3m",
            "token_no_default_policy": True,
        })
    sentinel = secrets.token_urlsafe(24)
    for version in (sentinel, secrets.token_urlsafe(24)):
        setup("kv/data/provider-example", {"data": {"credential": version}})
    setup("kv/data/other", {"data": {"credential": secrets.token_urlsafe(24)}})
    ca_pem = setup("pki/root/generate/internal",
                   {"common_name": "disposable application CA", "ttl": "12h"})["data"]["certificate"]
    setup("pki/roles/backend-example", {"allowed_domains": ["backend.example.internal"],
          "allow_bare_domains": True, "allow_subdomains": False, "allow_localhost": False,
          "allow_ip_sans": False, "server_flag": False, "client_flag": True, "max_ttl": "10m"})

    def login(client, role):
        return client.json("/v1/auth/cert/login", data={"name": role})["auth"]["client_token"]

    worker_token = login(worker, "worker")
    other_token = login(other, "other")
    worker.json("/v1/auth/cert/login", (400, 403), data={"name": "other"})
    worker.json("/v1/kv/data/other", 403, token=worker_token)
    other.json("/v1/kv/data/provider-example", 403, token=other_token)
    worker.json("/v1/kv/metadata", 403, method="LIST", token=worker_token)
    worker.json("/v1/kv/data/provider-example", 403, data={"data": {"credential": "denied"}}, token=worker_token)
    check(True, "OpenBao certificate role, cross-resource read, list and write denials")
    previous = worker.json("/v1/kv/data/provider-example?version=1", token=worker_token)["data"]
    current = worker.json("/v1/kv/data/provider-example", token=worker_token)["data"]
    check(previous["data"]["credential"] == sentinel and current["metadata"]["version"] == 2,
          "OpenBao KV version binding")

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
    check(True, "OpenBao PKI revocation available through current CRL")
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


def verify_id_token(token, jwks, issuer, nonce, folder):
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
    return (claims["iss"] == issuer and claims["aud"] == "core-browser" and claims["nonce"] == nonce
            and claims["iat"] <= int(time.time()) < claims["exp"] and 0 < claims["exp"] - claims["iat"] <= 600)


def identity_acceptance(stack):
    from html.parser import HTMLParser

    class LoginForm(HTMLParser):
        action = None

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "form" and attrs.get("id") == "kc-form-login":
                self.action = attrs["action"]

    idp, db, origin, callback, password, browser = stack.identity()
    issuer = origin + "/realms/booeluo"
    discovery = wait(lambda: browser.json(issuer + "/.well-known/openid-configuration"))
    check(discovery["issuer"] == issuer and discovery["authorization_response_iss_parameter_supported"]
          and "S256" in discovery["code_challenge_methods_supported"],
          "Keycloak discovery pins issuer and advertises RFC 9207 and S256")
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
    login = LoginForm()
    login.feed(html.decode())
    assert login.action
    redirect, _ = browser.call(login.action, (302, 303), form={"username": "fixture-user", "password": password})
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
    stack.hardening(idp, "/bin/bash")
    stack.hardening(db, "/bin/sh")
    check(not json.loads(podman("inspect", db))[0]["HostConfig"]["PortBindings"],
          "PostgreSQL has no host published port")
    check(all(line.split()[1] != "00000000" for line in
              podman("exec", db, "cat", "/proc/net/route").splitlines()[1:]),
          "PostgreSQL internal bridge has no IPv4 default route")
    _, html = browser.call(auth + "?" + parse.urlencode(pkce))
    login = LoginForm()
    login.feed(html.decode())
    redirect, _ = browser.call(login.action, (302, 303),
                               form={"username": "fixture-user", "password": password})
    new_code = parse.parse_qs(parse.urlsplit(redirect["Location"]).query)["code"][0]
    browser.json(token_url, 400, form=form | {"code": new_code, "code_verifier": secrets.token_urlsafe(48)})
    check(True, "Keycloak requires the matching S256 verifier")
    return idp


def lifecycle_acceptance(stack):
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
            output = command(sys.executable, "-B", str(ROOT / "scripts/securityctl.py"), "unseal")
            check("unsealed and instance verified" in output and
                  clients["operator"].json("/v1/sys/health")["cluster_id"] == state["cluster_id"],
                  "Lifecycle CLI unseals and preserves cluster identity after restart")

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
    finally:
        command("gpgconf", "--homedir", str(gpg_home), "--kill", "gpg-agent")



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
                lifecycle_acceptance(stack)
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
                    lifecycle_acceptance(lifecycle_stack)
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
