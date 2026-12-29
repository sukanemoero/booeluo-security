#!/usr/bin/env python3
"""Unit tests for Booeluo Security application-plane extensions."""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import securityctl  # noqa: E402


class TestRealmAndServiceAccount(unittest.TestCase):
    def setUp(self):
        self.realm = json.loads((ROOT / "deploy/keycloak/realm.json").read_text(encoding="utf-8"))
        self.clients = {c["clientId"]: c for c in self.realm["clients"]}

    def test_platform_admin_role_and_scope(self):
        roles = {r["name"] for r in self.realm["roles"]["realm"]}
        self.assertIn("backend-admin", roles)
        self.assertIn("platform-admin", roles)
        scopes = {s["name"] for s in self.realm["clientScopes"]}
        self.assertIn("core.accounts.admin", scopes)
        mappings = {m["clientScope"]: m["roles"] for m in self.realm["scopeMappings"]}
        self.assertEqual(mappings.get("core.accounts.admin"), ["platform-admin"])
        self.assertIn("core.accounts.admin", self.clients["frontend-gateway"]["optionalClientScopes"])

    def test_realm_sync_client_isolation(self):
        sync = self.clients["booeluo-realm-sync"]
        self.assertTrue(sync["serviceAccountsEnabled"])
        self.assertFalse(sync["standardFlowEnabled"])
        self.assertFalse(sync["directAccessGrantsEnabled"])
        self.assertFalse(sync["implicitFlowEnabled"])
        self.assertFalse(sync["fullScopeAllowed"])
        self.assertEqual(sync["attributes"]["booeluo.execution.delegation.enabled"], "false")
        all_scopes = set(sync["defaultClientScopes"]) | set(sync["optionalClientScopes"])
        self.assertNotIn("core-api-audience", all_scopes)
        self.assertNotIn("backend-api-audience", all_scopes)
        self.assertNotIn("core.execution.delegate", all_scopes)

        exec_client = self.clients["core-backend-execution"]
        allowed = exec_client["attributes"]["booeluo.execution.allowed.subject.clients"].split()
        self.assertNotIn("booeluo-realm-sync", allowed)

        users = {u["username"]: u for u in self.realm.get("users", [])}
        sa_user = users["service-account-booeluo-realm-sync"]
        self.assertEqual(sa_user["serviceAccountClientId"], "booeluo-realm-sync")
        # view-realm: provision-admin looks up the realm roles that it assigns.
        roles = {"manage-users", "view-users", "query-users", "manage-clients", "view-clients", "view-realm"}
        self.assertEqual(set(sa_user["clientRoles"]["realm-management"]), roles)
        # Without full scope, the admin API needs its audience and an explicit mapping of every role.
        self.assertIn("kc-admin-api", sync["defaultClientScopes"])
        mapped = {m["client"]: set(m["roles"]) for m in self.realm["clientScopeMappings"]["realm-management"]}
        self.assertEqual(mapped, {"booeluo-realm-sync": roles})
        holders = {c for c, d in self.clients.items()
                   if "kc-admin-api" in d.get("defaultClientScopes", []) + d.get("optionalClientScopes", [])}
        self.assertEqual(holders, {"booeluo-realm-sync"})

    def test_bootstrap_marker_is_kept_and_admin_only(self):
        # Keycloak silently drops undeclared user attributes, and a user must not be able to set this one.
        provider = self.realm["components"]["org.keycloak.userprofile.UserProfileProvider"][0]
        profile = json.loads(provider["config"]["kc.user.profile.config"][0])
        self.assertNotIn("unmanagedAttributePolicy", profile)
        attributes = {a["name"]: a for a in profile["attributes"]}
        self.assertEqual(attributes["booeluo_bootstrap_managed"]["permissions"], {"view": ["admin"], "edit": ["admin"]})


class TestOpenBaoPolicies(unittest.TestCase):
    def test_secret_path_validation(self):
        self.assertTrue(securityctl.is_valid_secret_path("providers/+"))
        self.assertTrue(securityctl.is_valid_secret_path("providers/openai"))
        self.assertFalse(securityctl.is_valid_secret_path("providers/*"))
        self.assertFalse(securityctl.is_valid_secret_path("+/default"))
        self.assertFalse(securityctl.is_valid_secret_path("providers/../other"))
        self.assertFalse(securityctl.is_valid_secret_path("*"))

    def test_write_only_policy_denies_kv_data_read(self):
        policy = securityctl.render_workload_policy({
            "name": "backend-credential-writer",
            "access": "write_only",
            "secret_paths": ["providers/+"],
        })
        self.assertIn('path "kv/data/providers/+" { capabilities = ["create", "update"] }', policy)
        self.assertIn('path "kv/delete/providers/+" { capabilities = ["update"] }', policy)
        self.assertIn('path "kv/destroy/providers/+" { capabilities = ["update"] }', policy)
        self.assertIn('path "kv/metadata/providers/+" { capabilities = ["read", "list"] }', policy)
        self.assertNotIn('path "kv/data/providers/+" { capabilities = ["read"]', policy)

    def test_read_policy_only_reads_kv_data(self):
        policy = securityctl.render_workload_policy({
            "name": "backend-provider-reader",
            "access": "read",
            "secret_paths": ["providers/+"],
        })
        self.assertIn('path "kv/data/providers/+" { capabilities = ["read"] }', policy)
        self.assertNotIn("create", policy)
        self.assertNotIn("destroy", policy)


class TestProvisionAdminIdempotence(unittest.TestCase):
    def test_existing_admin_is_not_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "client.secret"
            secret_file.write_text("dummy-secret", encoding="utf-8")
            os.chmod(secret_file, 0o600)
            pw_file = Path(tmp) / "initial-admin.password"
            calls = []

            def fake_admin(client, base_url, token, method, path, body=None, expected=(200,)):
                calls.append((method, path))
                if method == "GET" and "/users?" in path:
                    return [{
                        "id": "11111111-2222-3333-4444-555555555555",
                        "username": "admin",
                        "attributes": {"booeluo_bootstrap_managed": ["true"]},
                    }]
                if method == "GET" and "/role-mappings/realm" in path:
                    return [{"name": "backend-admin"}, {"name": "platform-admin"}]
                raise AssertionError(f"unexpected call: {method} {path}")

            buf = io.StringIO()
            with mock.patch.object(securityctl, "protected_path", side_effect=lambda p, **_: Path(p)), \
                 mock.patch.object(securityctl, "_kc_client_context", return_value=(None, "https://127.0.0.1:18443", "booeluo")), \
                 mock.patch.object(securityctl, "_realm_sync_token", return_value="tok"), \
                 mock.patch.object(securityctl, "_kc_admin_request", side_effect=fake_admin), \
                 mock.patch("sys.stdout", buf):
                securityctl.provision_admin_cmd("admin", str(pw_file), str(secret_file))

            self.assertFalse(pw_file.exists())
            self.assertEqual(len(calls), 2)
            out = json.loads(buf.getvalue())
            self.assertFalse(out["created"])
            self.assertEqual(out["subject"], "11111111-2222-3333-4444-555555555555")

    def test_refuses_to_adopt_unmanaged_existing_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "client.secret"
            secret_file.write_text("dummy-secret", encoding="utf-8")
            os.chmod(secret_file, 0o600)
            pw_file = Path(tmp) / "initial-admin.password"

            def fake_admin(client, base_url, token, method, path, body=None, expected=(200,)):
                if method == "GET" and "/users?" in path:
                    return [{"id": "99999999-2222-3333-4444-555555555555", "username": "admin"}]
                raise AssertionError(f"unexpected call: {method} {path}")

            with mock.patch.object(securityctl, "protected_path", side_effect=lambda p, **_: Path(p)), \
                 mock.patch.object(securityctl, "_kc_client_context", return_value=(None, "https://127.0.0.1:18443", "booeluo")), \
                 mock.patch.object(securityctl, "_realm_sync_token", return_value="tok"), \
                 mock.patch.object(securityctl, "_kc_admin_request", side_effect=fake_admin):
                with self.assertRaises(securityctl.Failure):
                    securityctl.provision_admin_cmd("admin", str(pw_file), str(secret_file))
            self.assertFalse(pw_file.exists())

    def test_creates_admin_with_temp_password_without_printing(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "client.secret"
            secret_file.write_text("dummy-secret", encoding="utf-8")
            os.chmod(secret_file, 0o600)
            pw_file = Path(tmp) / "initial-admin.password"
            created_users = []
            assigned_roles = []

            def fake_admin(client, base_url, token, method, path, body=None, expected=(200,)):
                if method == "GET" and "/users?" in path:
                    return [{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "username": "admin"}] if created_users else []
                if method == "POST" and path.endswith("/users"):
                    created_users.append(body)
                    return None
                if method == "GET" and "/roles/" in path:
                    return {"id": "role-" + path.rsplit("/", 1)[1], "name": path.rsplit("/", 1)[1]}
                if method == "POST" and path.endswith("/role-mappings/realm"):
                    assigned_roles.extend(r["name"] for r in body)
                    return None
                raise AssertionError(f"unexpected call: {method} {path}")

            buf = io.StringIO()
            with mock.patch.object(securityctl, "protected_path", side_effect=lambda p, **_: Path(p)), \
                 mock.patch.object(securityctl, "_kc_client_context", return_value=(None, "https://127.0.0.1:18443", "booeluo")), \
                 mock.patch.object(securityctl, "_realm_sync_token", return_value="tok"), \
                 mock.patch.object(securityctl, "_kc_admin_request", side_effect=fake_admin), \
                 mock.patch("sys.stdout", buf):
                securityctl.provision_admin_cmd("admin", str(pw_file), str(secret_file))

            self.assertTrue(pw_file.exists())
            self.assertEqual(pw_file.stat().st_mode & 0o777, 0o600)
            pw = pw_file.read_text(encoding="utf-8").strip()
            self.assertGreaterEqual(len(pw), 32)
            self.assertNotIn(pw, buf.getvalue())
            self.assertEqual(created_users[0]["requiredActions"], ["UPDATE_PASSWORD"])
            self.assertTrue(created_users[0]["credentials"][0]["temporary"])
            self.assertEqual(set(assigned_roles), {"backend-admin", "platform-admin"})
            out = json.loads(buf.getvalue())
            self.assertTrue(out["created"])


class TestManagedProviderPathMigration(unittest.TestCase):
    def test_only_exact_legacy_path_transition_with_explicit_opt_in(self):
        workloads = [
            ({"name": "backend-provider-reader", "access": "read", "uri_san": "spiffe://example/reader",
              "secret_paths": ["providers/+"], "token_ttl": 900}, "reader-ca"),
            ({"name": "backend-credential-writer", "access": "write_only", "uri_san": "spiffe://example/writer",
              "secret_paths": ["providers/+"], "token_ttl": 900}, "writer-ca"),
        ]
        old = [(record | {"secret_paths": ["providers/default"]}, pem) for record, pem in workloads]
        state = {"workloads_sha256": securityctl.share_digest(old)}
        with mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "0"}):
            self.assertFalse(securityctl.can_reconcile_provider_paths(state, workloads))
        with mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
            self.assertTrue(securityctl.can_reconcile_provider_paths(state, workloads))
            changed = [(workloads[0][0] | {"uri_san": "spiffe://example/other"}, workloads[0][1]), workloads[1]]
            self.assertFalse(securityctl.can_reconcile_provider_paths(state, changed))
            self.assertFalse(securityctl.can_reconcile_provider_paths(state, workloads[:1]))
            self.assertFalse(securityctl.can_reconcile_provider_paths({"workloads_sha256": "other"}, workloads))

    def test_reconciliation_requires_verified_cluster_and_share_set(self):
        shares = ["fixture-1", "fixture-2", "fixture-3"]
        state = {"bootstrap_complete": True, "cluster_id": "expected",
                 "shares_sha256": securityctl.share_digest(shares)}
        vault = mock.Mock()
        for health, current_shares in [
            ({"sealed": False, "cluster_id": "other"}, shares),
            ({"sealed": False, "cluster_id": "expected"}, ["other"]),
        ]:
            with self.assertRaises(securityctl.Failure):
                securityctl.verify_initialized_vault(Path("/fixture"), vault, state, current_shares, health)
        securityctl.verify_initialized_vault(Path("/fixture"), vault, state, shares,
                                           {"sealed": False, "cluster_id": "expected"})
        vault.assert_not_called()

    def test_canonical_digest_and_order_independence(self):
        w_reader = ({"name": "backend-provider-reader", "access": "read",
                     "uri_san": "spiffe://example/reader", "ca_file": "/run/a/ca.crt",
                     "secret_paths": ["providers/+"], "token_ttl": 900, "token_max_ttl": 1800}, "PEM-A\n")
        w_writer = ({"name": "backend-credential-writer", "access": "write_only",
                     "uri_san": "spiffe://example/writer", "ca_file": "/run/a/ca.crt",
                     "secret_paths": ["providers/+"], "token_ttl": 900, "token_max_ttl": 1800}, "PEM-A\n")
        old_ordered = [
            (w_reader[0] | {"secret_paths": ["providers/default"]}, w_reader[1]),
            (w_writer[0] | {"secret_paths": ["providers/default"]}, w_writer[1]),
        ]
        state_legacy = {"workloads_sha256": securityctl.share_digest(old_ordered)}
        state_canonical = {
            "workloads_sha256": "moved-runtime-dir",
            "workloads_canonical_sha256": securityctl.canonical_workloads_digest(old_ordered),
        }
        with mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
            self.assertTrue(securityctl.can_reconcile_provider_paths(state_legacy, [w_writer, w_reader]))
            moved_reader = (w_reader[0] | {"ca_file": "/run/b/ca.crt"}, w_reader[1])
            moved_writer = (w_writer[0] | {"ca_file": "/run/b/ca.crt"}, w_writer[1])
            self.assertTrue(securityctl.can_reconcile_provider_paths(state_canonical, [moved_reader, moved_writer]))
            # CA PEM change must be rejected even with opt-in.
            bad_ca = (w_reader[0], "PEM-DIFFERENT\n")
            self.assertFalse(securityctl.can_reconcile_provider_paths(state_canonical, [bad_ca, w_writer]))
            # TTL change must be rejected even with opt-in.
            bad_ttl = (w_reader[0] | {"token_ttl": 600}, w_reader[1])
            self.assertFalse(securityctl.can_reconcile_provider_paths(state_canonical, [bad_ttl, w_writer]))

    def test_ensure_vault_state_order_and_unseal_no_reconcile(self):
        workloads = [
            ({"name": "backend-provider-reader", "access": "read", "uri_san": "spiffe://example/reader",
              "secret_paths": ["providers/+"], "token_ttl": 900, "token_max_ttl": 1800}, "PEM"),
            ({"name": "backend-credential-writer", "access": "write_only", "uri_san": "spiffe://example/writer",
              "secret_paths": ["providers/+"], "token_ttl": 900, "token_max_ttl": 1800}, "PEM"),
        ]
        old = [(r | {"secret_paths": ["providers/default"]}, pem) for r, pem in workloads]
        shares = ["s1", "s2", "s3"]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            # Corrupt/incomplete instance.json should report incomplete state, not "workload roles changed".
            (directory / "instance.json").write_text(json.dumps({"bootstrap_complete": False}), encoding="utf-8")
            (directory / "shares.json").write_text(json.dumps(shares), encoding="utf-8")
            os.chmod(directory / "instance.json", 0o600)
            os.chmod(directory / "shares.json", 0o600)
            vault = mock.Mock()
            vault.health.return_value = {"initialized": True, "sealed": False, "cluster_id": "cid-1"}
            with mock.patch.object(securityctl, "protected_path", side_effect=lambda p, **_: Path(p)), \
                 mock.patch.object(securityctl, "configured_workloads", return_value=workloads), \
                 mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
                with self.assertRaisesRegex(securityctl.Failure, "without complete local state"):
                    securityctl.ensure_vault(directory, vault, bootstrap=False)

            # Valid state with legacy workloads: allow_reconcile=False (unseal) must refuse to mutate policy.
            valid_state = {
                "bootstrap_complete": True,
                "cluster_id": "cid-1",
                "shares_sha256": securityctl.share_digest(shares),
                "workloads_sha256": securityctl.share_digest(old),
            }
            (directory / "instance.json").write_text(json.dumps(valid_state), encoding="utf-8")
            os.chmod(directory / "instance.json", 0o600)
            with mock.patch.object(securityctl, "protected_path", side_effect=lambda p, **_: Path(p)), \
                 mock.patch.object(securityctl, "configured_workloads", return_value=workloads), \
                 mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
                with self.assertRaisesRegex(securityctl.Failure, "workload roles changed"):
                    securityctl.ensure_vault(directory, vault, bootstrap=False, allow_reconcile=False)
                vault.reconcile_workloads.assert_not_called()

    def test_reconcile_workloads_preserves_primary_error_when_revoke_fails(self):
        vault = object.__new__(securityctl.Vault)
        calls = []

        def fake_api(path, data=None, token=None, expected=(200,), timeout=10):
            calls.append(path)
            if path == "/v1/auth/cert/login":
                return {"auth": {"client_token": "op-tok"}}
            if path == "/v1/sys/policies/acl/workload-backend-provider-reader":
                raise securityctl.Failure("OpenBao /v1/sys/policies/acl/workload-backend-provider-reader: HTTP 403")
            if path == "/v1/auth/token/revoke-self":
                raise securityctl.Failure("connection reset during revoke")
            return None

        vault.api = fake_api
        workloads = [(
            {"name": "backend-provider-reader", "access": "read", "uri_san": "spiffe://example/reader",
             "secret_paths": ["providers/+"], "token_ttl": 900, "token_max_ttl": 1800},
            "PEM",
        )]
        with self.assertRaises(securityctl.Failure) as ctx:
            vault.reconcile_workloads(workloads)
        self.assertIn("backend-provider-reader", str(ctx.exception))
        self.assertIn("predate workload reconciliation", str(ctx.exception))
        self.assertIn("/v1/auth/token/revoke-self", calls)


class TestLogRedactionAndClientSync(unittest.TestCase):
    def test_redact_log_text_strips_secrets(self):
        sample = (
            "Authorization: Bearer eyJsecret.jwt.token\n"
            "X-Vault-Token: hvs.CAESIFakeSecretToken123456\n"
            "client_secret=super-secret-value password=\"my-pass\"\n"
            "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\n"
            "safe line: OpenBao ready\n"
        )
        cleaned = securityctl.redact_log_text(sample)
        self.assertNotIn("eyJsecret.jwt.token", cleaned)
        self.assertNotIn("hvs.CAESIFakeSecretToken123456", cleaned)
        self.assertNotIn("super-secret-value", cleaned)
        self.assertNotIn("my-pass", cleaned)
        self.assertNotIn("MIIEvAIBADANBgkqhkiG9w0BAQEF", cleaned)
        self.assertIn("safe line: OpenBao ready", cleaned)

    def test_sync_clients_updates_backchannel_and_missing_scopes(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "client.secret"
            secret_file.write_text("dummy-secret", encoding="utf-8")
            os.chmod(secret_file, 0o600)
            realm_file = Path(tmp) / "realm.json"
            realm_file.write_text(json.dumps({
                "clients": [{
                    "clientId": "frontend-gateway",
                    "redirectUris": ["https://app.example/auth/callback"],
                    "webOrigins": ["https://app.example"],
                    "secret": "gw-secret",
                    "optionalClientScopes": ["core-api-audience", "backend.admin"],
                    "attributes": {
                        "post.logout.redirect.uris": "https://app.example/posts",
                        "backchannel.logout.url": "https://app.example/auth/backchannel-logout",
                        "backchannel.logout.session.required": "true",
                    },
                }],
            }), encoding="utf-8")
            calls = []

            def fake_admin(client, base_url, token, method, path, body=None, expected=(200,)):
                calls.append((method, path, body))
                if method == "GET" and "/clients?" in path:
                    return [{
                        "id": "client-uuid-1",
                        "clientId": "frontend-gateway",
                        "redirectUris": ["https://app.example/auth/callback"],
                        "webOrigins": ["https://app.example"],
                        "secret": "gw-secret",
                        "optionalClientScopes": ["core-api-audience"],
                        "defaultClientScopes": ["basic"],
                        "attributes": {"post.logout.redirect.uris": "https://app.example/posts"},
                    }]
                if method == "GET" and path.endswith("/client-scopes"):
                    return [
                        {"id": "scope-core", "name": "core-api-audience"},
                        {"id": "scope-admin", "name": "backend.admin"},
                    ]
                return None

            buf = io.StringIO()
            with mock.patch.object(securityctl, "protected_path", side_effect=lambda p, **_: Path(p)), \
                 mock.patch.object(securityctl, "_kc_client_context", return_value=(None, "https://127.0.0.1:18443", "booeluo")), \
                 mock.patch.object(securityctl, "_realm_sync_token", return_value="tok"), \
                 mock.patch.object(securityctl, "_kc_admin_request", side_effect=fake_admin), \
                 mock.patch("sys.stdout", buf):
                securityctl.sync_clients_cmd(str(realm_file), str(secret_file))

            put_client = [c for c in calls if c[0] == "PUT" and c[1].endswith("/clients/client-uuid-1")]
            self.assertEqual(len(put_client), 1)
            self.assertEqual(
                put_client[0][2]["attributes"]["backchannel.logout.url"],
                "https://app.example/auth/backchannel-logout",
            )
            put_scope = [c for c in calls if c[0] == "PUT" and "/optional-client-scopes/scope-admin" in c[1]]
            self.assertEqual(len(put_scope), 1)
            self.assertEqual(json.loads(buf.getvalue())["updated"], ["frontend-gateway"])


class TestIsolatedRealOpenBaoPolicyUpgrade(unittest.TestCase):
    """Gate G02 proof against a real isolated local OpenBao server when `bao` is installed."""

    def test_real_openbao_legacy_to_managed_provider_namespace_upgrade(self):
        import shutil
        import socket
        import ssl
        import subprocess
        import time
        from urllib import error as urlerror, request as urlrequest

        bao_bin = shutil.which("bao")
        if not bao_bin:
            self.skipTest("local OpenBao binary (`bao`) not installed on PATH")

        def pick_port():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]

        def gen_cert(tmpdir, name, ca_base=None, ext=""):
            key = tmpdir / f"{name}.key"
            crt = tmpdir / f"{name}.crt"
            csr = tmpdir / f"{name}.csr"
            cfg = tmpdir / f"{name}.cnf"
            if ca_base is None:
                subprocess.run([
                    "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "2",
                    "-subj", f"/CN={name}",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                ], check=True, capture_output=True)
            else:
                cfg.write_text(f"[v3]\n{ext}\n", encoding="utf-8")
                subprocess.run([
                    "openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={name}",
                ], check=True, capture_output=True)
                subprocess.run([
                    "openssl", "x509", "-req", "-in", str(csr),
                    "-CA", str(ca_base.with_suffix(".crt")), "-CAkey", str(ca_base.with_suffix(".key")),
                    "-CAcreateserial", "-out", str(crt), "-days", "2",
                    "-extfile", str(cfg), "-extensions", "v3",
                ], check=True, capture_output=True)
            os.chmod(key, 0o600)
            os.chmod(crt, 0o600)
            return tmpdir / name

        def bao_call(url, ca, client_base, path, data=None, token=None, method=None):
            ctx = ssl.create_default_context(cafile=str(ca))
            ctx.load_cert_chain(str(client_base.with_suffix(".crt")), str(client_base.with_suffix(".key")))
            body = json.dumps(data).encode("utf-8") if data is not None else None
            headers = {"Content-Type": "application/json"} if body is not None else {}
            if token:
                headers["X-Vault-Token"] = token
            req = urlrequest.Request(f"{url}{path}", data=body, headers=headers,
                                     method=method or ("POST" if body is not None else "GET"))
            opener = urlrequest.build_opener(urlrequest.ProxyHandler({}), urlrequest.HTTPSHandler(context=ctx))
            try:
                with opener.open(req, timeout=10) as resp:
                    raw = resp.read()
                    return resp.status, (json.loads(raw) if raw else None)
            except urlerror.HTTPError as exc:
                with exc:
                    raw = exc.read()
                    return exc.code, (json.loads(raw) if raw else None)

        tmp_parent = os.getenv("SECURITY_TMPDIR")
        if not tmp_parent:
            default_tmp = Path(tempfile.gettempdir())
            if default_tmp.lstat().st_uid in (0, os.getuid()):
                tmp_parent = str(default_tmp)
            else:
                tmp_parent = str(ROOT.parent)
        with tempfile.TemporaryDirectory(prefix=".booeluo-g02-", dir=tmp_parent) as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            raft = root / "raft"
            raft.mkdir(mode=0o700)
            state_dir = root / "unseal"
            state_dir.mkdir(mode=0o700)

            ca = gen_cert(root, "ca")
            srv = gen_cert(root, "server", ca, "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1")
            op = gen_cert(root, "operator", ca, "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth")
            reader = gen_cert(root, "reader", ca, "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://example.internal/workload/backend")
            writer = gen_cert(root, "writer", ca, "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://example.internal/workload/backend-writer")
            ca_file = ca.with_suffix(".crt")
            port = pick_port()
            cluster_port = pick_port()
            url = f"https://127.0.0.1:{port}"
            hcl = root / "bao.hcl"
            hcl.write_text(
                f'ui = false\n'
                f'disable_mlock = true\n'
                f'storage "raft" {{ path = "{raft}" node_id = "g02-node" }}\n'
                f'listener "tcp" {{\n'
                f'  address = "127.0.0.1:{port}"\n'
                f'  cluster_address = "127.0.0.1:{cluster_port}"\n'
                f'  tls_cert_file = "{srv.with_suffix(".crt")}"\n'
                f'  tls_key_file = "{srv.with_suffix(".key")}"\n'
                f'  tls_client_ca_file = "{ca_file}"\n'
                f'  tls_require_and_verify_client_cert = true\n'
                f'  tls_min_version = "tls12"\n'
                f'}}\n'
                f'api_addr = "{url}"\n'
                f'cluster_addr = "https://127.0.0.1:{cluster_port}"\n',
                encoding="utf-8",
            )
            proc = subprocess.Popen(
                [bao_bin, "server", f"-config={hcl}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                workloads_file = root / "workloads.json"
                def write_workloads(paths, reader_san="spiffe://example.internal/workload/backend", ttl=900):
                    workloads_file.write_text(json.dumps({"workloads": [
                        {
                            "name": "backend-provider-reader",
                            "uri_san": reader_san,
                            "ca_file": str(ca_file),
                            "access": "read",
                            "secret_paths": paths,
                            "token_ttl": ttl,
                            "token_max_ttl": 1800,
                        },
                        {
                            "name": "backend-credential-writer",
                            "uri_san": "spiffe://example.internal/workload/backend-writer",
                            "ca_file": str(ca_file),
                            "access": "write_only",
                            "secret_paths": paths,
                            "token_ttl": 900,
                            "token_max_ttl": 1800,
                        },
                    ]}), encoding="utf-8")
                    os.chmod(workloads_file, 0o600)

                write_workloads(["providers/default"])
                env = {
                    "SECURITY_VAULT_URL": url,
                    "SECURITY_VAULT_CA": str(ca_file),
                    "SECURITY_VAULT_OPERATOR_CERT": str(op.with_suffix(".crt")),
                    "SECURITY_VAULT_OPERATOR_KEY": str(op.with_suffix(".key")),
                    "SECURITY_VAULT_WORKLOADS": str(workloads_file),
                    "SECURITY_READY_TIMEOUT": "30",
                }
                with mock.patch.dict(os.environ, env, clear=False):
                    vault = securityctl.Vault()
                    securityctl.wait_for(vault.health, "isolated OpenBao listener")
                    # Initialize without PGP (3 shares, threshold 2) to test real OpenBao ACL/reconcile behavior directly.
                    init = vault.api("/v1/sys/init", {"secret_shares": 3, "secret_threshold": 2}, timeout=40)
                    keys = init["keys_base64"]
                    for k in keys[:2]:
                        vault.api("/v1/sys/unseal", {"key": k})
                    health = securityctl.wait_for(lambda: vault.api(securityctl.HEALTH), "isolated OpenBao active")
                    legacy_workloads = securityctl.configured_workloads()
                    vault.configure_operator(init["root_token"], legacy_workloads)
                    cluster_id = health["cluster_id"]
                    fake_encrypted_shares = ["share-a", "share-b", "share-c"]
                    securityctl.durable_json(state_dir, "shares.json", fake_encrypted_shares)
                    securityctl.durable_json(state_dir, "instance.json", {
                        "cluster_id": cluster_id,
                        "shares_sha256": securityctl.share_digest(fake_encrypted_shares),
                        "workloads_sha256": securityctl.share_digest(legacy_workloads),
                        "bootstrap_complete": True,
                    })

                    # 1. Under legacy providers/default: writer can write providers/default, DENIED on providers/conn_7_abc, DENIED on reading secrets.
                    st, w_login = bao_call(url, ca_file, writer, "/v1/auth/cert/login", {"name": "backend-credential-writer"})
                    self.assertEqual(st, 200)
                    w_tok = w_login["auth"]["client_token"]
                    st, _ = bao_call(url, ca_file, writer, "/v1/kv/data/providers/default",
                                     {"data": {"api_key": "legacy-sentinel"}}, token=w_tok)
                    self.assertEqual(st, 200)
                    st, _ = bao_call(url, ca_file, writer, "/v1/kv/data/providers/default", token=w_tok)
                    self.assertEqual(st, 403, "write_only role must be denied reading secret data")
                    st, _ = bao_call(url, ca_file, writer, "/v1/kv/data/providers/conn_7_abc",
                                     {"data": {"api_key": "blocked-under-legacy"}}, token=w_tok)
                    self.assertEqual(st, 403, "legacy providers/default policy must deny owned path providers/conn_7_abc")

                    # 2. Switch workloads to providers/+ WITHOUT opt-in: ensure_vault must refuse.
                    write_workloads(["providers/+"])
                    with mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "0"}):
                        with self.assertRaisesRegex(securityctl.Failure, "workload roles changed"):
                            securityctl.ensure_vault(state_dir, vault, bootstrap=False)

                    # 3. With opt-in, SAN mutation must STILL be rejected.
                    write_workloads(["providers/+"], reader_san="spiffe://example.internal/workload/attacker")
                    with mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
                        with self.assertRaisesRegex(securityctl.Failure, "workload roles changed"):
                            securityctl.ensure_vault(state_dir, vault, bootstrap=False)

                    # 4. Exact opted-in providers/default -> providers/+ migration succeeds without regenerating cluster/data.
                    write_workloads(["providers/+"])
                    with mock.patch.dict(os.environ, {"SECURITY_RECONCILE_PROVIDER_PATHS": "1"}):
                        securityctl.ensure_vault(state_dir, vault, bootstrap=False)
                        # Repeat is idempotent and safe.
                        securityctl.ensure_vault(state_dir, vault, bootstrap=False)

                    after_health = vault.api(securityctl.HEALTH)
                    self.assertEqual(after_health["cluster_id"], cluster_id)

                    # 5. Re-login writer & reader and verify exact least-privilege boundaries on providers/+.
                    st, w_login2 = bao_call(url, ca_file, writer, "/v1/auth/cert/login", {"name": "backend-credential-writer"})
                    self.assertEqual(st, 200)
                    w_tok2 = w_login2["auth"]["client_token"]
                    st, r_login = bao_call(url, ca_file, reader, "/v1/auth/cert/login", {"name": "backend-provider-reader"})
                    self.assertEqual(st, 200)
                    r_tok = r_login["auth"]["client_token"]

                    # Pre-existing legacy secret preserved and readable by reader.
                    st, legacy_read = bao_call(url, ca_file, reader, "/v1/kv/data/providers/default?version=1", token=r_tok)
                    self.assertEqual(st, 200)
                    self.assertEqual(legacy_read["data"]["data"]["api_key"], "legacy-sentinel")

                    # Writer can write owned path with CAS=0, update with CAS=1, read metadata, delete, destroy — NEVER read data!
                    st, v1 = bao_call(url, ca_file, writer, "/v1/kv/data/providers/conn_7_abc",
                                      {"options": {"cas": 0}, "data": {"api_key": "owned-v1"}}, token=w_tok2)
                    self.assertEqual(st, 200)
                    self.assertEqual(v1["data"]["version"], 1)
                    # Stale CAS=0 must fail (400 in KV v2).
                    st, _ = bao_call(url, ca_file, writer, "/v1/kv/data/providers/conn_7_abc",
                                     {"options": {"cas": 0}, "data": {"api_key": "stale-cas"}}, token=w_tok2)
                    self.assertEqual(st, 400)
                    st, v2 = bao_call(url, ca_file, writer, "/v1/kv/data/providers/conn_7_abc",
                                      {"options": {"cas": 1}, "data": {"api_key": "owned-v2"}}, token=w_tok2)
                    self.assertEqual(st, 200)
                    self.assertEqual(v2["data"]["version"], 2)
                    st, meta = bao_call(url, ca_file, writer, "/v1/kv/metadata/providers/conn_7_abc", token=w_tok2)
                    self.assertEqual(st, 200)
                    self.assertEqual(meta["data"]["current_version"], 2)
                    # Writer DENIED secret read, multi-segment path, and unrelated prefix.
                    self.assertEqual(bao_call(url, ca_file, writer, "/v1/kv/data/providers/conn_7_abc", token=w_tok2)[0], 403)
                    self.assertEqual(bao_call(url, ca_file, writer, "/v1/kv/data/providers/conn_7_abc/nested",
                                              {"data": {"api_key": "x"}}, token=w_tok2)[0], 403)
                    self.assertEqual(bao_call(url, ca_file, writer, "/v1/kv/data/other/secret",
                                              {"data": {"api_key": "x"}}, token=w_tok2)[0], 403)

                    # Reader can read exact pinned versions 1 and 2; DENIED write, metadata, delete, destroy, nested, unrelated.
                    st, r_v1 = bao_call(url, ca_file, reader, "/v1/kv/data/providers/conn_7_abc?version=1", token=r_tok)
                    self.assertEqual(st, 200)
                    self.assertEqual(r_v1["data"]["data"]["api_key"], "owned-v1")
                    st, r_v2 = bao_call(url, ca_file, reader, "/v1/kv/data/providers/conn_7_abc?version=2", token=r_tok)
                    self.assertEqual(st, 200)
                    self.assertEqual(r_v2["data"]["data"]["api_key"], "owned-v2")
                    self.assertEqual(bao_call(url, ca_file, reader, "/v1/kv/data/providers/conn_7_abc",
                                              {"data": {"api_key": "forged"}}, token=r_tok)[0], 403)
                    self.assertEqual(bao_call(url, ca_file, reader, "/v1/kv/metadata/providers/conn_7_abc", token=r_tok)[0], 403)
                    self.assertEqual(bao_call(url, ca_file, reader, "/v1/kv/destroy/providers/conn_7_abc",
                                              {"versions": [1]}, token=r_tok)[0], 403)
                    self.assertEqual(bao_call(url, ca_file, reader, "/v1/kv/data/providers/conn_7_abc/nested", token=r_tok)[0], 403)
                    self.assertEqual(bao_call(url, ca_file, reader, "/v1/kv/data/other/secret", token=r_tok)[0], 403)

                    # Writer can destroy version 1 while version 2 remains pinned and readable.
                    self.assertEqual(bao_call(url, ca_file, writer, "/v1/kv/destroy/providers/conn_7_abc",
                                              {"versions": [1]}, token=w_tok2)[0], 204)
                    st, r_v1_after = bao_call(url, ca_file, reader, "/v1/kv/data/providers/conn_7_abc?version=1", token=r_tok)
                    self.assertIn(st, (200, 404))
                    if st == 200:
                        self.assertIsNone(r_v1_after["data"]["data"])
                        self.assertTrue(r_v1_after["data"]["metadata"]["destroyed"])
                    st, r_v2_after = bao_call(url, ca_file, reader, "/v1/kv/data/providers/conn_7_abc?version=2", token=r_tok)
                    self.assertEqual(st, 200)
                    self.assertEqual(r_v2_after["data"]["data"]["api_key"], "owned-v2")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
