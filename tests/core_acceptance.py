#!/usr/bin/env python3
"""Exercise real Core browser, RFC 9068 API, execution delegation, and key rotation contracts."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import configparser
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import tempfile
import time
from urllib import parse

from acceptance import (
    HTTP, Stack, b64, check, command, create_ca, decode_b64, leaf, podman, port, tls_context, totp_code, wait, write,
)

CORE_REVISION = (
    os.getenv("CORE_EXPECTED_SHA", "").strip()
    or "f73a7716c9021d024eee17ece14d021d39dcf2ab"
)
FIXTURE_SUBJECT = "dbed48ce-ec4d-4ddb-8b22-51f46c638c6d"
OTHER_SUBJECT = "e7a2b419-5c3a-4f9e-9b18-8c42d1a06f3e"
BACKEND_SPIFFE_URI = "spiffe://security.example.internal/workload/backend"
OTHER_SPIFFE_URI = "spiffe://security.example.internal/workload/frontend"
EXECUTION_GRANT_TYPE = "urn:booeluo:params:oauth:grant-type:execution-delegation"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class Form(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csrf = None
        self.action = None
        self.forms = {}
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") == "authenticity_token":
            self.csrf = attrs["value"]
        if tag == "form":
            fid = attrs.get("id") or "default"
            self.current = {"action": attrs.get("action"), "inputs": {}}
            self.forms[fid] = self.current
            if fid == "kc-form-login":
                self.action = attrs.get("action")
        elif tag == "input" and self.current is not None and attrs.get("name"):
            self.current["inputs"][attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def jwt_parts(token):
    header_b64, claims_b64, sig_b64 = token.split(".")
    return json.loads(decode_b64(header_b64)), json.loads(decode_b64(claims_b64)), sig_b64


def forge_rsa_jwt(directory, header, claims):
    key = directory / f"rogue-{secrets.token_hex(4)}.key"
    command("openssl", "genrsa", "-out", str(key), "2048")
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    c = b64(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{h}.{c}"
    msg = directory / f"rogue-msg-{secrets.token_hex(4)}"
    sig = directory / f"rogue-sig-{secrets.token_hex(4)}"
    write(msg, signing_input)
    command("openssl", "dgst", "-sha256", "-sign", str(key), "-out", str(sig), str(msg))
    return f"{signing_input}.{b64(sig.read_bytes())}"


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

    def identity_with_mtls(self, browser_callback, api_callback, bridge):
        auth = self.directory / "auth"
        db = self.directory / "db"
        auth.mkdir(mode=0o700)
        db.mkdir(mode=0o700)
        (auth / "import").mkdir(mode=0o700)
        dbdata = self.directory / "pgdata"
        dbdata.mkdir(mode=0o700)
        dbca = create_ca(self.directory, "db-transport")
        authca = create_ca(self.directory, "auth-transport")
        workload_ca = create_ca(self.directory, "workload-mtls-ca")
        leaf(db / "server", "security-db", dbca, "serverAuth", "DNS:security-db")
        leaf(auth / "db-client", "keycloak", dbca, "clientAuth")
        leaf(auth / "server", "localhost", authca, "serverAuth", "DNS:localhost,DNS:fixture-idp")
        leaf(self.directory / "backend-workload", "core-backend-execution", workload_ca, "clientAuth",
             f"URI:{BACKEND_SPIFFE_URI}")
        leaf(self.directory / "other-workload", "core-backend-execution", workload_ca, "clientAuth",
             f"URI:{OTHER_SPIFFE_URI}")

        truststore_password = secrets.token_urlsafe(24)
        command("keytool", "-importcert", "-noprompt", "-trustcacerts", "-alias", "workload-ca",
                "-file", str(workload_ca.with_suffix(".crt")),
                "-keystore", str(auth / "workload-truststore.p12"),
                "-storetype", "PKCS12", "-storepass", truststore_password)
        (auth / "workload-truststore.p12").chmod(0o600)

        command("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(auth / "db-client.key"),
                "-outform", "DER", "-out", str(auth / "db-client.der"))
        shutil.copyfile(dbca.with_suffix(".crt"), auth / "db-ca.crt")
        shutil.copyfile(dbca.with_suffix(".crt"), db / "client-ca.crt")
        shutil.copyfile(Path(__file__).resolve().parents[1] / "deploy/postgres/pg_hba.conf", db / "pg_hba.conf")
        write(db / "bootstrap-password", secrets.token_urlsafe(32))

        init_sql = self.directory / "init-keycloak.sql"
        shutil.copyfile(Path(__file__).resolve().parents[1] / "deploy/postgres/init-keycloak.sql", init_sql)
        init_sql.chmod(0o600)

        host_port = port()
        origin = f"https://localhost:{host_port}"
        password = secrets.token_urlsafe(32)
        other_password = secrets.token_urlsafe(32)
        admin_password = secrets.token_urlsafe(32)
        api_secret = secrets.token_urlsafe(32)

        realm = json.loads((Path(__file__).resolve().parents[1] / "deploy/keycloak/realm.json").read_text())
        for client in realm["clients"]:
            if client["clientId"] == "core-browser":
                client["redirectUris"] = [browser_callback]
                client["attributes"]["post.logout.redirect.uris"] = browser_callback
            elif client["clientId"] == "core-api-client":
                client["secret"] = api_secret
                client["redirectUris"] = [api_callback]
                client["attributes"]["post.logout.redirect.uris"] = api_callback
        realm["users"] = [
            {
                "id": FIXTURE_SUBJECT, "username": "fixture-user", "enabled": True,
                "firstName": "Fixture", "lastName": "User", "email": "fixture@example.invalid",
                "emailVerified": True, "credentials": [{"type": "password", "value": password}],
            },
            {
                "id": OTHER_SUBJECT, "username": "other-user", "enabled": True,
                "firstName": "Other", "lastName": "User", "email": "other@example.invalid",
                "emailVerified": True, "credentials": [{"type": "password", "value": other_password}],
            },
        ]
        write(auth / "import/booeluo-realm.json", json.dumps(realm))
        config = (Path(__file__).resolve().parents[1] / "deploy/keycloak/keycloak.conf.example").read_text()
        config = config.replace("https://localhost:18443", origin)
        config += (
            f"\nhttps-client-auth=request\n"
            f"https-trust-store-file=/run/security/workload-truststore.p12\n"
            f"https-trust-store-password={truststore_password}\n"
            f"https-trust-store-type=PKCS12\n"
            f"bootstrap-admin-username=fixture-admin\n"
            f"bootstrap-admin-password={admin_password}\n"
        )
        write(auth / "keycloak.conf", config)
        self.entry_args = {
            "db": self.unit("db")["Exec"].split(),
            "keycloak": self.unit("keycloak")["Exec"].split(),
        }
        network = self.network("identity")
        dbname = self.start("db", network, "--network-alias", "security-db",
                            "--env", "POSTGRES_PASSWORD_FILE=/run/security/bootstrap-password",
                            "--env", "POSTGRES_INITDB_ARGS=--auth-local=peer --auth-host=scram-sha-256",
                            "--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=16m",
                            "--volume", f"{db}:/run/security:ro,Z", "--volume", f"{dbdata}:/var/lib/postgresql/data:rw,Z",
                            "--volume", f"{init_sql}:/docker-entrypoint-initdb.d/10-keycloak.sql:ro,Z")
        wait(lambda: podman("exec", dbname, "pg_isready", "-U", "postgres"))
        wait(lambda: podman("exec", dbname, "pg_isready", "-h", "127.0.0.1"))
        idp = self.start("keycloak", network, "--network", f"{bridge}:alias=fixture-idp",
                         "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m",
                         "--tmpfs", "/opt/keycloak/data:rw,nosuid,nodev,noexec,mode=1777,size=64m",
                         "--volume", f"{auth}:/run/security:ro,Z",
                         "--volume", f"{auth / 'import'}:/opt/keycloak/data/import:ro,Z",
                         publish=f"{host_port}:8443")
        auth_ca_crt = authca.with_suffix(".crt")
        return {
            "idp": idp, "db": dbname, "origin": origin, "auth_ca": auth_ca_crt,
            "password": password, "other_password": other_password,
            "admin_password": admin_password, "api_secret": api_secret,
            "browser": HTTP(origin, tls_context(auth_ca_crt), cookies=True),
            "other_browser": HTTP(origin, tls_context(auth_ca_crt), cookies=True),
            "backend_mtls": HTTP(origin, tls_context(auth_ca_crt, self.directory / "backend-workload")),
            "other_mtls": HTTP(origin, tls_context(auth_ca_crt, self.directory / "other-workload")),
            "plain_http": HTTP(origin, tls_context(auth_ca_crt)),
        }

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
        legacy_sql = root / "core-legacy.sql"
        shutil.copyfile(source / "db/structure.sql", legacy_sql)
        legacy_sql.chmod(0o600)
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
                        "--volume", f"{legacy_sql}:/legacy.sql:ro,Z", instance="core-db")
        wait(lambda: podman("exec", db, "pg_isready", "-h", "127.0.0.1"))
        psql = ("exec", db, "psql", "-XAtq", "-U", "postgres", "-v", "ON_ERROR_STOP=1")
        podman(*psql, "-c", "CREATE ROLE core_fixture LOGIN", "-c", "CREATE DATABASE core_fixture OWNER core_fixture")
        podman(*psql, "-d", "core_fixture", "-c", "SET ROLE core_fixture", "-f", "/legacy.sql")
        podman(*psql, "-d", "core_fixture", "-c", """
            INSERT INTO users (id, name, name_normalized, password_hash, level)
            VALUES (1701, 'fixture-user', 'fixture-user', 'synthetic-disabled', 20),
                   (1702, 'other-user', 'other-user', 'synthetic-disabled', 20)
        """)
        reachable = "https://fixture-idp:8443/realms/booeluo/protocol/openid-connect"
        env = {
            "CORE_PUBLIC_HOST": "localhost",
            "CORE_OIDC_ISSUER": issuer,
            "CORE_OIDC_AUTHORIZATION_URL": issuer + "/protocol/openid-connect/auth",
            "CORE_OIDC_TOKEN_URL": reachable + "/token",
            "CORE_OIDC_JWKS_URL": reachable + "/certs",
            "CORE_OIDC_CLIENT_ID": "core-browser",
            "CORE_OIDC_API_AUDIENCE": "core-api",
            "CORE_OIDC_API_CLIENTS": "core-api-client",
            "CORE_OIDC_EXECUTION_AUDIENCE": "core-execution",
            "CORE_OIDC_EXECUTION_CLIENTS": "core-backend-execution",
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
        server = self.start("core", network, *options, publish=f"{parse.urlsplit(origin).port}:8443")
        core = HTTP(origin, tls_context(web_ca.with_suffix(".crt"), root / "core-browser-peer"), cookies=True)
        wait(lambda: core.call("/up"))
        return core, server, psql + ("-d", "core_fixture")

    def runner(self, server, code, extra_env=None):
        env = ["--env", "CORE_ACCOUNT_OPERATOR=enabled", "--env", "CORE_ACCOUNT_OPERATOR_ROLE=core_fixture"]
        for key, value in (extra_env or {}).items():
            env += ["--env", f"{key}={value}"]
        return command(
            "podman", "exec", "-i", *env, server, "/app/script/core/runtime",
            "bundle", "exec", "rails", "runner", "-",
            stdin=code.encode(),
        )

    def admin(self, server, code, extra_env=None):
        prefix = "operator = Core::AccountOperator.new(operator_ref: 'acceptance', evidence_ref: 'synthetic:ownership')\n"
        return self.runner(server, prefix + code + "\n", extra_env=extra_env)


def exercise(stack, source):
    origin = f"https://localhost:{port()}"
    browser_callback = origin + "/core/auth/callback"
    api_callback = origin + "/api/auth/callback"
    bridge = stack.network("oidc-peer")
    idp = stack.identity_with_mtls(browser_callback, api_callback, bridge)
    issuer = idp["origin"] + "/realms/booeluo"
    oidc = issuer + "/protocol/openid-connect"
    wait(lambda: idp["browser"].json(issuer + "/.well-known/openid-configuration"))
    core, server, db = stack.core_services(source, origin, issuer, bridge)

    capabilities = core.json("/core/v1/capabilities")
    check(capabilities["authentication_configured"] and capabilities["service_delegation"],
          "Core reports authentication and execution delegation configured")

    def browser_login(client_http, username, password, client_id, redirect_uri, scope, *, acr_values=None, otp_secret=None, otp_offset=0):
        verifier = secrets.token_urlsafe(48)
        query_params = {
            "client_id": client_id, "redirect_uri": redirect_uri, "scope": scope,
            "response_type": "code", "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "code_challenge_method": "S256",
            "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()),
        }
        if acr_values:
            query_params["acr_values"] = acr_values
        headers, html = client_http.call(oidc + "/auth?" + parse.urlencode(query_params), (200, 302))
        enrolled_secret = otp_secret
        for _ in range(4):
            if "Location" in headers:
                loc = parse.urlsplit(headers["Location"])
                if loc._replace(query="").geturl() == redirect_uri:
                    break
                headers, html = client_http.call(headers["Location"], (200, 302, 303))
                continue
            form = Form()
            form.feed(html.decode())
            if "kc-form-login" in form.forms:
                headers, html = client_http.call(form.forms["kc-form-login"]["action"], (200, 302, 303),
                                                 form={"username": username, "password": password})
            elif "kc-totp-settings-form" in form.forms:
                tf = form.forms["kc-totp-settings-form"]
                enrolled_secret = tf["inputs"]["totpSecret"]
                submit = {"totp": totp_code(enrolled_secret), "totpSecret": enrolled_secret,
                          "userLabel": "core-e2e-totp"}
                if "mode" in tf["inputs"]:
                    submit["mode"] = tf["inputs"]["mode"]
                headers, html = client_http.call(tf["action"], (200, 302, 303), form=submit)
            elif "kc-otp-login-form" in form.forms:
                of = form.forms["kc-otp-login-form"]
                assert enrolled_secret is not None
                headers, html = client_http.call(
                    of["action"], (200, 302, 303),
                    form=dict(of["inputs"]) | {"otp": totp_code(enrolled_secret, time.time() + otp_offset)},
                )
            else:
                raise AssertionError(f"unexpected Keycloak form(s): {list(form.forms)}")
        target = parse.urlsplit(headers["Location"])
        assert target._replace(query="").geturl() == redirect_uri
        code = parse.parse_qs(target.query)["code"][0]
        form = {
            "client_id": client_id, "grant_type": "authorization_code",
            "redirect_uri": redirect_uri, "code": code, "code_verifier": verifier,
        }
        if client_id == "core-api-client":
            form["client_secret"] = idp["api_secret"]
        tokens = client_http.json(oidc + "/token", form=form)
        return tokens, enrolled_secret

    def authorize_core():
        _, html = core.call("/user/login")
        login = Form()
        login.feed(html.decode())
        assert login.csrf
        headers, _ = core.call("/core/auth/start", 302, headers={"Origin": origin},
                               form={"authenticity_token": login.csrf})
        headers, html = idp["browser"].call(headers["Location"], (200, 302))
        if "Location" not in headers:
            form = Form()
            form.feed(html.decode())
            headers, _ = idp["browser"].call(form.action, 302,
                                             form={"username": "fixture-user", "password": idp["password"]})
        target = parse.urlsplit(headers["Location"])
        assert target._replace(query="").geturl() == browser_callback
        return dict(parse.parse_qsl(target.query))

    def finish(params, status):
        return core.call(browser_callback + "?" + parse.urlencode(params), status)

    # 1. Browser SSO negative + positive checks
    finish(authorize_core() | {"iss": "https://wrong.invalid"}, 401)
    finish(authorize_core() | {"state": secrets.token_urlsafe(32)}, 401)
    finish(authorize_core(), 401)
    query = "SELECT count(*) FROM core_sessions"
    check(podman(*db, "-c", query) == "0",
          "Core rejects wrong callback issuer/state and does not auto-link matching native names")

    stack.admin(
        server,
        'operator.link!(user_id: 1701, issuer: ENV.fetch("CORE_OIDC_ISSUER"), subject: ENV.fetch("FIXTURE_SUBJECT"))\n'
        'operator.link!(user_id: 1702, issuer: ENV.fetch("CORE_OIDC_ISSUER"), subject: ENV.fetch("OTHER_SUBJECT"))',
        extra_env={"FIXTURE_SUBJECT": FIXTURE_SUBJECT, "OTHER_SUBJECT": OTHER_SUBJECT},
    )
    params = authorize_core()
    headers, _ = finish(params, 302)
    check(parse.urlsplit(headers["Location"]).path == "/user/home"
          and podman(*db, "-c", "SELECT user_id FROM core_sessions") == "1701",
          "Real Keycloak login maps the explicitly linked native Core ID")
    finish(params, 401)

    # Seed an active Strategy + Profile + Model + Connection owned by user 1701 (not shared with 1702).
    seeded = json.loads(stack.runner(server, """
        owner = User.find(1701)
        registry = Core::Registry.new(owner)
        _, conn = registry.create!(name: "Fixture Connection", kind: "connection", settings: {
          "protocol" => "https-json", "endpoint" => "https://provider.example.invalid/v1",
          "credential_ref" => "security:backend_provider_v1", "provider" => "openrouter",
          "dialect" => "openai_v1", "auth" => "bearer", "capabilities" => ["chat"]
        })
        _, model = registry.create!(name: "Fixture Model", kind: "model", dependency_id: conn.id, settings: {
          "model_code" => "fixture-model", "display_name" => "Fixture Model",
          "capabilities" => ["chat"], "modalities" => ["text"],
          "context_window" => 256, "max_output_tokens" => 128
        })
        _, profile = registry.create!(name: "Fixture Profile", kind: "profile",
          settings: { "overrides" => { "temperature" => 0.4, "max_output_tokens" => 64 } },
          bindings: [{ "model_revision_id" => model.id, "role" => "primary", "priority" => 0,
                       "overrides" => { "max_output_tokens" => 32 } }])
        strategy, rev = registry.create!(name: "Fixture Strategy", kind: "strategy", dependency_id: profile.id,
          settings: { "semantics_version" => 1, "timeout_seconds" => 20, "max_attempts" => 2, "budget_tokens" => 256 })
        registry.activate!(strategy.id, generation: 0, revision_id: rev.id)
        puts({ strategy_id: strategy.id, revision_id: rev.id }.to_json)
    """).splitlines()[-1])
    strategy_id = seeded["strategy_id"]
    revision_id = seeded["revision_id"]

    # 2. Browser tokens strictly separated from Core API and execution endpoints
    browser_tokens, _ = browser_login(idp["browser"], "fixture-user", idp["password"],
                                      "core-browser", browser_callback, "openid")
    bh, bc, _ = jwt_parts(browser_tokens["access_token"])
    check(bh.get("typ") == "JWT" and "client_id" not in bc,
          "Browser access token remains non-RFC9068 and isolated from API profile")
    for token in (browser_tokens["access_token"], browser_tokens["id_token"]):
        core.call("/core/v1/resources", 401, headers={"Authorization": f"Bearer {token}"})
        core.call("/core/v1/execution-snapshot", 401, headers={"Authorization": f"Bearer {token}"}, data={})
    check(True, "Core rejects browser access and ID tokens on API and execution endpoints")

    # 3. Real Keycloak RFC 9068 API tokens accepted by Core with exact scope separation
    read_tokens, _ = browser_login(idp["browser"], "fixture-user", idp["password"],
                                   "core-api-client", api_callback, "openid core.registry.read")
    rh, rc, _ = jwt_parts(read_tokens["access_token"])
    print(f"OBSERVED core-api-client header={rh} aud={rc.get('aud')!r} client_id={rc.get('client_id')!r} scope={rc.get('scope')!r} ttl={rc.get('exp', 0) - rc.get('iat', 0)}", flush=True)
    aud_values = [rc.get("aud")] if isinstance(rc.get("aud"), str) else list(rc.get("aud") or [])
    check(
        rh.get("typ") == "at+jwt" and rh.get("alg") == "RS256" and aud_values == ["core-api"]
        and rc.get("client_id") == "core-api-client" and isinstance(rc.get("jti"), str)
        and rc.get("sub") == FIXTURE_SUBJECT and 1 <= rc["exp"] - rc["iat"] <= 300
        and "core.registry.read" in rc.get("scope", "").split(),
        "Keycloak issues RFC 9068 RS256 API access token with at+jwt, client_id, exact aud, jti and bounded TTL",
    )
    listed = core.json("/core/v1/resources", headers={"Authorization": f"Bearer {read_tokens['access_token']}"})
    check(any(item["id"] == strategy_id for item in listed["items"]),
          "Real Core accepts real Keycloak RFC 9068 API token for core.registry.read")
    core.call(f"/core/v1/resources/{strategy_id}/snapshot", 401,
              headers={"Authorization": f"Bearer {read_tokens['access_token']}"})
    core.call("/core/v1/execution-snapshot", 401,
              headers={"Authorization": f"Bearer {read_tokens['access_token']}"}, data={})

    use_tokens, _ = browser_login(idp["browser"], "fixture-user", idp["password"],
                                  "core-api-client", api_callback, "openid core.registry.use")
    resolved = core.json(f"/core/v1/resources/{strategy_id}/resolution",
                         headers={"Authorization": f"Bearer {use_tokens['access_token']}"})
    ordinary_snapshot = core.json(f"/core/v1/resources/{strategy_id}/snapshot",
                                  headers={"Authorization": f"Bearer {use_tokens['access_token']}"})
    core.call("/core/v1/resources", 401, headers={"Authorization": f"Bearer {use_tokens['access_token']}"})
    core.call("/core/v1/execution-snapshot", 401,
              headers={"Authorization": f"Bearer {use_tokens['access_token']}"}, data={})
    check(
        resolved["revision_id"] == revision_id
        and "security:backend_provider_v1" not in json.dumps(ordinary_snapshot)
        and "provider.example.invalid" not in json.dumps(ordinary_snapshot),
        "Core enforces strict scope separation between core.registry.read, core.registry.use, and execution",
    )

    # 4. Execution delegation requires aal2 assurance by default; reject aal1, client_credentials, and generic token-exchange
    admin_tok = idp["plain_http"].json(
        idp["origin"] + "/realms/master/protocol/openid-connect/token",
        form={"client_id": "admin-cli", "grant_type": "password",
              "username": "fixture-admin", "password": idp["admin_password"]},
    )["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}

    aal1_delegate_tokens, _ = browser_login(idp["browser"], "fixture-user", idp["password"],
                                            "core-api-client", api_callback, "openid core.execution.delegate")
    aal1_delegate = aal1_delegate_tokens["access_token"]
    assert jwt_parts(aal1_delegate)[1].get("acr") == "aal1"
    core.call("/core/v1/execution-snapshot", 401,
              headers={"Authorization": f"Bearer {aal1_delegate}"}, data={})

    base_delegation = {
        "grant_type": EXECUTION_GRANT_TYPE,
        "client_id": "core-backend-execution",
        "subject_token": aal1_delegate,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "core_resource_id": str(strategy_id),
        "core_revision_id": str(revision_id),
        "core_job_id": "job:e2e-001",
    }
    # Password-only (aal1) delegation is denied by default (booeluo.execution.required.acr=aal2)
    low_acr_err = idp["backend_mtls"].json(oidc + "/token", 400, form=base_delegation)
    assert low_acr_err.get("error") == "insufficient_user_authentication"
    # Generic client_credentials and RFC 8693 token-exchange are disabled on core-backend-execution
    cc_err = idp["backend_mtls"].json(oidc + "/token", (400, 401, 403), form={
        "grant_type": "client_credentials", "client_id": "core-backend-execution",
    })
    assert "access_token" not in cc_err
    te_err = idp["backend_mtls"].json(oidc + "/token", (400, 401, 403), form={
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id": "core-backend-execution",
        "subject_token": aal1_delegate,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "audience": "core-execution",
    })
    assert "access_token" not in te_err
    check(True, "Execution client denies password-only aal1 delegation, client_credentials, and generic token-exchange")

    # Enroll TOTP and step up fixture-user to aal2 for verified high-assurance delegation
    for uid in (FIXTURE_SUBJECT, OTHER_SUBJECT):
        u = idp["plain_http"].json(idp["origin"] + f"/admin/realms/booeluo/users/{uid}", headers=admin_headers)
        u["requiredActions"] = ["CONFIGURE_TOTP"]
        idp["plain_http"].call(idp["origin"] + f"/admin/realms/booeluo/users/{uid}",
                               204, method="PUT", headers=admin_headers, data=u)
    idp["plain_http"].call(idp["origin"] + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}/logout",
                           204, headers=admin_headers, data={})
    _, fixture_totp = browser_login(idp["browser"], "fixture-user", idp["password"],
                                    "core-api-client", api_callback, "openid core.registry.read")
    delegate_tokens, _ = browser_login(idp["browser"], "fixture-user", idp["password"],
                                       "core-api-client", api_callback, "openid core.execution.delegate",
                                       acr_values="aal2", otp_secret=fixture_totp, otp_offset=30)
    delegate_token = delegate_tokens["access_token"]
    assert jwt_parts(delegate_token)[1].get("acr") == "aal2"
    base_delegation["subject_token"] = delegate_token

    # No workload mTLS cert -> rejected
    idp["plain_http"].json(oidc + "/token", (400, 401), form=base_delegation)
    # Wrong workload mTLS cert (frontend SAN instead of backend SAN) -> rejected
    idp["other_mtls"].json(oidc + "/token", (400, 401), form=base_delegation)
    # Unauthorized client (core-api-client) calling execution delegation grant -> rejected
    idp["plain_http"].json(oidc + "/token", (400, 401, 403), form=base_delegation | {
        "client_id": "core-api-client", "client_secret": idp["api_secret"],
    })
    # Wrong subject_token kinds (browser access, browser ID, read-only API, use-only API) -> rejected
    for bad_token in (browser_tokens["access_token"], browser_tokens["id_token"],
                      read_tokens["access_token"], use_tokens["access_token"]):
        idp["backend_mtls"].json(oidc + "/token", 400, form=base_delegation | {"subject_token": bad_token})
    # Claim/parameter injection attempts -> rejected
    for injected_key in ("sub", "actor", "requested_subject", "audience", "aud", "scope", "exp", "jti"):
        idp["backend_mtls"].json(oidc + "/token", 400, form=base_delegation | {injected_key: "injected"})
    # Invalid job-context parameters -> rejected
    for bad_fields in ({"core_resource_id": "0"}, {"core_revision_id": "-5"}, {"core_job_id": "bad/job"}):
        idp["backend_mtls"].json(oidc + "/token", 400, form=base_delegation | bad_fields)
    check(True, "Execution delegation rejects missing/wrong workload mTLS cert, unauthorized clients, wrong tokens, and claim injection")

    # 5. Valid real execution delegation + Core redemption + replay + concurrency + permission denial
    grant_resp = idp["backend_mtls"].json(oidc + "/token", form=base_delegation)
    grant_token = grant_resp["access_token"]
    gh, gc, _ = jwt_parts(grant_token)
    check(
        gh.get("typ") == "at+jwt" and gh.get("alg") == "RS256"
        and gc.get("iss") == issuer and gc.get("sub") == FIXTURE_SUBJECT
        and gc.get("aud") == "core-execution" and gc.get("client_id") == "core-backend-execution"
        and gc.get("scope") == "core.registry.execute" and isinstance(gc.get("jti"), str)
        and gc.get("core_resource_id") == strategy_id and gc.get("core_revision_id") == revision_id
        and gc.get("core_job_id") == "job:e2e-001"
        and gc.get("act") == {"sub": BACKEND_SPIFFE_URI}
        and gc.get("acr") == "aal2"
        and 1 <= gc["exp"] - gc["iat"] <= 60
        and "refresh_token" not in grant_resp,
        "Real mTLS Backend workload obtains <=60s aal2 job-bound RFC 9068 execution grant from Keycloak",
    )
    # Verify Keycloak recorded the execution delegation audit event without leaking token bytes
    events = idp["plain_http"].json(
        idp["origin"] + "/admin/realms/booeluo/events?type=TOKEN_EXCHANGE&max=20", headers=admin_headers
    )
    matching_events = [
        ev for ev in events
        if ev.get("details", {}).get("core_job_id") == "job:e2e-001"
        and ev.get("details", {}).get("core_resource_id") == str(strategy_id)
        and ev.get("details", {}).get("core_revision_id") == str(revision_id)
        and ev.get("details", {}).get("workload_identity") == BACKEND_SPIFFE_URI
    ]
    check(bool(matching_events) and grant_token not in json.dumps(events) and delegate_token not in json.dumps(events),
          "Keycloak audits execution delegation job context and workload identity without logging tokens")
    # Prevent execution grant chaining / re-exchange
    idp["backend_mtls"].json(oidc + "/token", 400, form=base_delegation | {"subject_token": grant_token})
    # Execution grant cannot be used on regular Core API endpoints (audience confusion)
    core.call("/core/v1/resources", 401, headers={"Authorization": f"Bearer {grant_token}"})

    redeem_hdrs, redeem_body = core.call("/core/v1/execution-snapshot", 200,
                                         headers={"Authorization": f"Bearer {grant_token}"}, data={})
    snapshot = json.loads(redeem_body)
    check(
        redeem_hdrs.get("Cache-Control") == "no-store"
        and snapshot["job_id"] == "job:e2e-001"
        and snapshot["strategy_revision_id"] == revision_id
        and re.fullmatch(r"sha256:[0-9a-f]{64}", snapshot["snapshot_id"])
        and "security:backend_provider_v1" in redeem_body.decode()
        and snapshot["effective_bindings"][0]["effective_parameters"]["max_output_tokens"] == 32,
        "Real Core redeems real Keycloak execution grant and returns immutable snapshot",
    )

    # Replay rejection
    replay = core.json("/core/v1/execution-snapshot", 409,
                       headers={"Authorization": f"Bearer {grant_token}"}, data={})
    check(replay["error"]["code"] == "execution_grant_consumed",
          "Core rejects replayed execution grant with HTTP 409")

    # Concurrent redemption: exactly 1 succeeds (200), remaining 5 fail with replay conflict (409)
    concurrent_grant = idp["backend_mtls"].json(
        oidc + "/token", form=base_delegation | {"core_job_id": "job:e2e-concurrent"}
    )["access_token"]
    assert jwt_parts(concurrent_grant)[1]["jti"] != gc["jti"]

    def attempt_redeem(_):
        client = HTTP(origin, tls_context(stack.directory / "core-web-ca.crt", stack.directory / "core-browser-peer"))
        try:
            client.call("/core/v1/execution-snapshot", 200,
                        headers={"Authorization": f"Bearer {concurrent_grant}"}, data={})
            return 200
        except AssertionError as exc:
            if "received 409" in str(exc):
                return 409
            raise

    with ThreadPoolExecutor(6) as pool:
        statuses = list(pool.map(attempt_redeem, range(6)))
    check(statuses.count(200) == 1 and statuses.count(409) == 5,
          "Core atomic redemption allows exactly one of six concurrent redemptions and rejects five replays")

    # Resource permission denial (other-user 1702 has no access to user 1701's strategy) + wrong revision
    _, other_totp = browser_login(idp["other_browser"], "other-user", idp["other_password"],
                                  "core-api-client", api_callback, "openid core.registry.read")
    other_delegate_tokens, _ = browser_login(idp["other_browser"], "other-user", idp["other_password"],
                                             "core-api-client", api_callback, "openid core.execution.delegate",
                                             acr_values="aal2", otp_secret=other_totp, otp_offset=30)
    other_delegate = other_delegate_tokens["access_token"]
    other_grant = idp["backend_mtls"].json(
        oidc + "/token", form=base_delegation | {"subject_token": other_delegate, "core_job_id": "job:e2e-denied"}
    )["access_token"]
    core.call("/core/v1/execution-snapshot", 404, headers={"Authorization": f"Bearer {other_grant}"}, data={})
    wrong_rev_grant = idp["backend_mtls"].json(
        oidc + "/token", form=base_delegation | {"core_revision_id": str(revision_id + 999), "core_job_id": "job:e2e-badrev"}
    )["access_token"]
    core.call("/core/v1/execution-snapshot", 404, headers={"Authorization": f"Bearer {wrong_rev_grant}"}, data={})
    check(True, "Core denies execution redemption for unauthorized user and non-active revision")

    # 6. Tampered, expired, wrong-issuer, wrong-audience, wrong-typ, unknown-key tokens rejected by real Core
    h_seg, c_seg, s_seg = grant_token.split(".")
    tampered_claims = json.loads(decode_b64(c_seg))
    tampered_claims["core_job_id"] = "job:tampered"
    tampered_token = f"{h_seg}.{b64(json.dumps(tampered_claims).encode())}.{s_seg}"
    core.call("/core/v1/execution-snapshot", 401, headers={"Authorization": f"Bearer {tampered_token}"}, data={})

    now = int(time.time())
    for label, hdr, clm in (
        ("unknown-key", {"alg": "RS256", "typ": "at+jwt", "kid": "unknown-kid-xyz"},
         {"iss": issuer, "sub": FIXTURE_SUBJECT, "aud": "core-api", "client_id": "core-api-client",
          "scope": "core.registry.read", "jti": "j1", "iat": now - 5, "exp": now + 60}),
        ("expired", {"alg": "RS256", "typ": "at+jwt", "kid": rh["kid"]},
         {"iss": issuer, "sub": FIXTURE_SUBJECT, "aud": "core-api", "client_id": "core-api-client",
          "scope": "core.registry.read", "jti": "j2", "iat": now - 120, "exp": now - 10}),
        ("wrong-iss", {"alg": "RS256", "typ": "at+jwt", "kid": rh["kid"]},
         {"iss": "https://rogue.invalid/realms/booeluo", "sub": FIXTURE_SUBJECT, "aud": "core-api",
          "client_id": "core-api-client", "scope": "core.registry.read", "jti": "j3", "iat": now - 5, "exp": now + 60}),
        ("wrong-typ", {"alg": "RS256", "typ": "JWT", "kid": rh["kid"]},
         {"iss": issuer, "sub": FIXTURE_SUBJECT, "aud": "core-api", "client_id": "core-api-client",
          "scope": "core.registry.read", "jti": "j4", "iat": now - 5, "exp": now + 60}),
    ):
        forged = forge_rsa_jwt(stack.directory, hdr, clm)
        core.call("/core/v1/resources", 401, headers={"Authorization": f"Bearer {forged}"})
    check(True, "Core rejects tampered, unknown-key, expired, wrong-issuer, and wrong-typ tokens")

    # 7. Real Keycloak Signing-Key Rotation + Core JWKS refresh (verify RSA key size 2048..4096)
    old_kid = rh["kid"]
    old_keys_meta = idp["plain_http"].json(idp["origin"] + "/admin/realms/booeluo/keys", headers=admin_headers)
    old_component_id = next(k["providerId"] for k in old_keys_meta["keys"] if k["kid"] == old_kid)
    realm_id = idp["plain_http"].json(idp["origin"] + "/admin/realms/booeluo", headers=admin_headers)["id"]

    # Add a new higher-priority RS256 key (overlap period: both keys published in JWKS)
    idp["plain_http"].call(
        idp["origin"] + "/admin/realms/booeluo/components", 201, headers=admin_headers,
        data={
            "name": "rsa-rotated-key",
            "providerId": "rsa-generated",
            "providerType": "org.keycloak.keys.KeyProvider",
            "parentId": realm_id,
            "config": {
                "priority": ["200"],
                "enabled": ["true"],
                "active": ["true"],
                "algorithm": ["RS256"],
                "keySize": ["2048"],
            },
        },
    )
    jwks_after = idp["plain_http"].json(oidc + "/certs")
    rs256_jwks = [k for k in jwks_after["keys"] if k.get("use") == "sig" and k.get("alg") == "RS256"]
    for jwk in rs256_jwks:
        modulus_bits = int.from_bytes(decode_b64(jwk["n"]), "big").bit_length()
        assert 2048 <= modulus_bits <= 4096
    kids_after = {k["kid"] for k in rs256_jwks}
    rotated_read_tokens, _ = browser_login(idp["browser"], "fixture-user", idp["password"],
                                           "core-api-client", api_callback, "openid core.registry.read")
    rotated_read = rotated_read_tokens["access_token"]
    rotated_delegate_tokens, _ = browser_login(idp["browser"], "fixture-user", idp["password"],
                                               "core-api-client", api_callback, "openid core.execution.delegate",
                                               acr_values="aal2", otp_secret=fixture_totp, otp_offset=30)
    rotated_delegate = rotated_delegate_tokens["access_token"]
    new_kid = jwt_parts(rotated_read)[0]["kid"]
    rotated_grant = idp["backend_mtls"].json(
        oidc + "/token", form=base_delegation | {"subject_token": rotated_delegate, "core_job_id": "job:e2e-rotated"}
    )["access_token"]
    assert new_kid != old_kid and old_kid in kids_after and new_kid in kids_after
    assert jwt_parts(rotated_grant)[0]["kid"] == new_kid

    # Wait past Core's 5-second JWKS retry delay so Core refreshes JWKS on the new kid.
    time.sleep(6)
    core.json("/core/v1/resources", headers={"Authorization": f"Bearer {rotated_read}"})
    core.json("/core/v1/execution-snapshot", headers={"Authorization": f"Bearer {rotated_grant}"}, data={})
    check(True, "Real Keycloak RS256 signing-key rotation propagates to JWKS and Core accepts rotated API and execution tokens")

    # Retire old key and verify Keycloak stops trusting it
    old_comp = idp["plain_http"].json(idp["origin"] + f"/admin/realms/booeluo/components/{old_component_id}",
                                      headers=admin_headers)
    old_comp["config"]["enabled"] = ["false"]
    old_comp["config"]["active"] = ["false"]
    idp["plain_http"].call(idp["origin"] + f"/admin/realms/booeluo/components/{old_component_id}",
                           204, method="PUT", headers=admin_headers, data=old_comp)
    idp["backend_mtls"].json(oidc + "/token", 400, form=base_delegation | {"subject_token": delegate_token,
                                                                           "core_job_id": "job:e2e-oldkey"})
    check(True, "Disabled signing key is rejected immediately by Security execution delegation")

    # Revoking human Keycloak session immediately blocks execution delegation even for unexpired subject_token
    idp["plain_http"].call(idp["origin"] + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}/logout",
                           204, headers=admin_headers, data={})
    idp["backend_mtls"].json(oidc + "/token", 400, form=base_delegation | {"subject_token": rotated_delegate,
                                                                           "core_job_id": "job:e2e-revoked"})
    check(True, "Keycloak session logout immediately blocks execution delegation for unexpired subject tokens")

    # 8. Core business suspension revokes session and blocks login & API access
    stack.admin(server, "operator.suspend!(user_id: 1701)")
    finish(authorize_core(), 401)
    core.call("/core/v1/resources", 401, headers={"Authorization": f"Bearer {rotated_read}"})
    check(podman(*db, "-c", query) == "0",
          "Core business suspension revokes its session and blocks new login and API tokens")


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
        except Exception:
            for name in stack.containers:
                state = podman("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name)
                print(f"Fixture {name}: {state}", flush=True)
                try:
                    import subprocess
                    logs = subprocess.run(["podman", "logs", "--tail", "40", name],
                                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
                    print(logs.stdout, flush=True)
                except Exception:
                    pass
            raise
        finally:
            stack.close()


if __name__ == "__main__":
    main()
