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


if __name__ == "__main__":
    unittest.main()
