#!/usr/bin/env python3
"""Exercise the real Core browser account contract against pinned local images."""
import argparse
import configparser
import hashlib
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import tempfile
from urllib import parse

from acceptance import (
    HTTP, Stack, b64, check, command, create_ca, leaf, podman, port, tls_context, wait, write,
)

CORE_REVISION = "30ebf1a08dd28f022c548fcaef11040a777341b7"
FIXTURE_SUBJECT = "dbed48ce-ec4d-4ddb-8b22-51f46c638c6d"


class Form(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csrf = None
        self.action = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") == "authenticity_token":
            self.csrf = attrs["value"]
        if tag == "form" and attrs.get("id") == "kc-form-login":
            self.action = attrs["action"]


class CoreStack(Stack):
    def __init__(self, directory, keycloak, core):
        super().__init__(directory, keycloak)
        self.core = core

    def unit(self, role):
        if role != "core":
            return super().unit(role)
        cfg = configparser.ConfigParser()
        cfg["Container"] = {
            "Image": self.core, "User": "1000:1000", "UserNS": "keep-id:uid=1000,gid=1000",
            "PodmanArgs": "--pids-limit=128 --memory=768m --memory-swap=768m --cpus=2 --ulimit=core=0:0",
        }
        return cfg["Container"]

    def core_services(self, source, origin, issuer, bridge):
        root = self.directory
        pg = root / "core-pg"
        pg.mkdir(mode=0o700)
        pgdata = root / "core-pg-data"
        pgdata.mkdir(mode=0o700)
        app = root / "core-app"
        app.mkdir(mode=0o700)
        db_ca = create_ca(root, "core-db-ca")
        web_ca = create_ca(root, "core-web-ca")
        leaf(pg / "server", "fixture-core-db", db_ca, "serverAuth", "DNS:fixture-core-db")
        leaf(app / "database-client", "core_fixture", db_ca, "clientAuth")
        leaf(app / "server", "localhost", web_ca, "serverAuth", "DNS:localhost")
        leaf(root / "core-browser-peer", "browser-peer", web_ca, "clientAuth")
        shutil.copyfile(db_ca.with_suffix(".crt"), pg / "client-ca.crt")
        shutil.copyfile(db_ca.with_suffix(".crt"), app / "database-ca.crt")
        shutil.copyfile(web_ca.with_suffix(".crt"), app / "core_tls_ca")
        shutil.copyfile(root / "auth-transport.crt", app / "idp-ca.crt")
        (app / "server.crt").rename(app / "core_tls_cert")
        (app / "server.key").rename(app / "core_tls_key")
        write(pg / "pg_hba.conf", "local all postgres peer\nhostssl core_fixture core_fixture all cert\n")
        write(pg / "bootstrap-password", secrets.token_urlsafe(32))
        write(app / "core_session_key", secrets.token_hex(64))
        write(app / "core_database_url",
              "postgresql://core_fixture@fixture-core-db/core_fixture?sslmode=verify-full"
              "&sslrootcert=/run/core/database-ca.crt&sslcert=/run/core/database-client.crt"
              "&sslkey=/run/core/database-client.key")
        network = self.network("core-db")
        db = self.start("db", network, "--network-alias", "fixture-core-db",
                        "--env", "POSTGRES_PASSWORD_FILE=/run/security/bootstrap-password",
                        "--env", "POSTGRES_INITDB_ARGS=--auth-local=peer --auth-host=scram-sha-256",
                        "--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                        "--volume", f"{pg}:/run/security:ro,Z", "--volume", f"{pgdata}:/var/lib/postgresql/data:rw,Z",
                        "--volume", f"{source / 'db/structure.sql'}:/legacy.sql:ro", instance="core-db")
        wait(lambda: podman("exec", db, "pg_isready", "-h", "127.0.0.1"))
        psql = ("exec", db, "psql", "-XAtq", "-U", "postgres", "-v", "ON_ERROR_STOP=1")
        podman(*psql, "-c", "CREATE ROLE core_fixture LOGIN", "-c", "CREATE DATABASE core_fixture OWNER core_fixture")
        podman(*psql, "-d", "core_fixture", "-c", "SET ROLE core_fixture", "-f", "/legacy.sql")
        podman(*psql, "-d", "core_fixture", "-c", """
            INSERT INTO users (id, name, name_normalized, password_hash, level)
            VALUES (1701, 'fixture-user', 'fixture-user', 'synthetic-disabled', 20)
        """)
        reachable = "https://fixture-idp:8443/realms/booeluo/protocol/openid-connect"
        env = {
            "CORE_PUBLIC_HOST": "localhost",
            "CORE_OIDC_ISSUER": issuer,
            "CORE_OIDC_AUTHORIZATION_URL": issuer + "/protocol/openid-connect/auth",
            "CORE_OIDC_TOKEN_URL": reachable + "/token",
            "CORE_OIDC_JWKS_URL": reachable + "/certs",
            "CORE_OIDC_CLIENT_ID": "core-browser",
            # Enable the read gate in this fixture only to verify the negative contract.
            "CORE_OIDC_API_AUDIENCE": "core-api",
            "CORE_OIDC_API_CLIENTS": "core-browser",
            "CORE_OIDC_REDIRECT_URI": origin + "/core/auth/callback",
            "SSL_CERT_FILE": "/run/core/idp-ca.crt",
        }
        options = ["--network", bridge, "--volume", f"{app}:/run/core:ro,Z"]
        for location, size in (("/tmp", "64m"), ("/app/tmp", "96m"), ("/app/log", "32m")):
            options.extend(("--tmpfs", f"{location}:rw,nosuid,nodev,noexec,mode=1777,size={size}"))
        for key, value in env.items():
            options.extend(("--env", f"{key}={value}"))
        self.entry_args["core"] = [
            "/bin/sh", "-ec", "bundle exec rails db:migrate && exec bundle exec puma -C config/puma.rb",
        ]
        # One-shot migration is limited to this disposable DB and fixture role.
        server = self.start("core", network, *options, publish=f"{parse.urlsplit(origin).port}:8443")
        core = HTTP(origin, tls_context(web_ca.with_suffix(".crt"), root / "core-browser-peer"), cookies=True)
        wait(lambda: core.call("/up"))
        return core, server, psql + ("-d", "core_fixture")

    def admin(self, server, code, subject=False):
        env = ["--env", "CORE_ACCOUNT_OPERATOR=enabled", "--env", "CORE_ACCOUNT_OPERATOR_ROLE=core_fixture"]
        if subject:
            env += ["--env", f"FIXTURE_SUBJECT={FIXTURE_SUBJECT}"]
        command("podman", "exec", "-i", *env, server, "/app/script/core/runtime", "bundle", "exec", "rails", "runner", "-",
                stdin=("operator = Core::AccountOperator.new(operator_ref: 'acceptance', "
                       "evidence_ref: 'synthetic:ownership')\n" + code + "\n").encode())


def exercise(stack, source):
    origin = f"https://localhost:{port()}"
    bridge = stack.network("oidc-peer")
    _, _, idp_origin, callback, password, browser = stack.identity(origin + "/core/auth/callback", bridge)
    issuer = idp_origin + "/realms/booeluo"
    wait(lambda: browser.json(issuer + "/.well-known/openid-configuration"))
    core, server, db = stack.core_services(source, origin, issuer, bridge)

    def authorize():
        _, html = core.call("/user/login")
        login = Form()
        login.feed(html.decode())
        assert login.csrf
        headers, _ = core.call("/core/auth/start", 302, headers={"Origin": origin},
                               form={"authenticity_token": login.csrf})
        headers, html = browser.call(headers["Location"], (200, 302))
        if "Location" not in headers:
            form = Form()
            form.feed(html.decode())
            headers, _ = browser.call(form.action, 302, form={"username": "fixture-user", "password": password})
        target = parse.urlsplit(headers["Location"])
        assert target._replace(query="").geturl() == callback
        return dict(parse.parse_qsl(target.query))

    def finish(params, status):
        return core.call(callback + "?" + parse.urlencode(params), status)

    finish(authorize() | {"iss": "https://wrong.invalid"}, 401)
    finish(authorize() | {"state": secrets.token_urlsafe(32)}, 401)
    finish(authorize(), 401)
    query = "SELECT count(*) FROM core_sessions"
    check(podman(*db, "-c", query) == "0",
          "Core rejects wrong callback issuer/state and does not auto-link matching native names")
    stack.admin(server, 'operator.link!(user_id: 1701, issuer: ENV.fetch("CORE_OIDC_ISSUER"), '
                'subject: ENV.fetch("FIXTURE_SUBJECT"))', subject=True)
    params = authorize()
    headers, _ = finish(params, 302)
    check(parse.urlsplit(headers["Location"]).path == "/user/home"
          and podman(*db, "-c", "SELECT user_id FROM core_sessions") == "1701",
          "Real Keycloak login maps the explicitly linked native Core ID")
    finish(params, 401)

    verifier = secrets.token_urlsafe(48)
    oidc = issuer + "/protocol/openid-connect"
    query_params = {
        "client_id": "core-browser", "redirect_uri": callback, "scope": "openid",
        "response_type": "code", "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
        "code_challenge_method": "S256", "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()),
    }
    headers, _ = browser.call(oidc + "/auth?" + parse.urlencode(query_params), 302)
    code = parse.parse_qs(parse.urlsplit(headers["Location"]).query)["code"][0]
    tokens = browser.json(oidc + "/token", form={
        "client_id": "core-browser", "grant_type": "authorization_code", "redirect_uri": callback,
        "code": code, "code_verifier": verifier,
    })
    for token in (tokens["access_token"], tokens["id_token"]):
        core.call("/core/v1/resources", 401, headers={"Authorization": f"Bearer {token}"})
    unavailable = core.json("/core/v1/execution-snapshot", 503,
                            headers={"Authorization": f"Bearer {tokens['access_token']}"}, data={})
    check(unavailable["error"]["code"] == "execution_delegation_unavailable",
          "Core rejects browser bearer tokens and execution remains disabled")
    stack.admin(server, "operator.suspend!(user_id: 1701)")
    finish(authorize(), 401)
    check(podman(*db, "-c", query) == "0", "Core business suspension revokes its session and blocks new login")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tmpdir", type=Path, required=True)
    parser.add_argument("--core-source", type=Path, required=True)
    parser.add_argument("--keycloak-image", required=True)
    parser.add_argument("--core-image", required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if any(os.getenv(key) for key in ("CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST")):
        parser.error("unset remote container engine configuration")
    if os.geteuid() == 0 or podman("info", "--format", "{{.Host.Security.Rootless}}") != "true":
        parser.error("requires local Rootless Podman")
    if command("findmnt", "--target", str(args.tmpdir), "--noheadings", "--output", "FSTYPE") != "tmpfs":
        parser.error("fixture parent must already be on tmpfs")
    for image in (args.keycloak_image, args.core_image):
        if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", image):
            parser.error("exact local image IDs are required")
    source = args.core_source.resolve(strict=True)
    if command("git", "-C", str(source), "rev-parse", "HEAD") != CORE_REVISION or command(
            "git", "-C", str(source), "status", "--porcelain"):
        parser.error("Core fixture source must be a clean checkout at the pinned revision")
    if podman("image", "inspect", "--format", '{{index .Labels "org.opencontainers.image.revision"}}',
              args.core_image) != CORE_REVISION:
        parser.error("Core image must be built and labeled at the pinned revision")
    with tempfile.TemporaryDirectory(prefix="security-core-", dir=args.tmpdir) as scratch:
        stack = CoreStack(Path(scratch), args.keycloak_image, args.core_image)
        try:
            exercise(stack, source)
        finally:
            stack.close()


if __name__ == "__main__":
    main()
