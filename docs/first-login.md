# First login

Complete the [local setup](operations.md#prepare-and-install-quadlets) before starting
either service. There are no default usernames or passwords.

## Keycloak: sign in as an administrator

1. Before the **first start with an empty Keycloak database**, add these
   settings to your runtime `auth/keycloak.conf`. Replace the password
   placeholder with a strong password from your password manager. The file
   must be on tmpfs with permissions `0600`.

   ```properties
   bootstrap-admin-username=setup-admin
   bootstrap-admin-password=REPLACE_WITH_YOUR_OWN_PASSWORD
   ```

2. Run `make up`. Trust the Keycloak TLS CA in your browser, then open
   [the local Admin Console](https://localhost:18443/admin/master/console/).
   Sign in with the username and password from step 1.
3. Create a named administrator in the `master` realm and grant the required
   admin roles. Test that account in a private browser window. Delete the
   temporary account in Keycloak and remove the two bootstrap settings from
   `keycloak.conf`.

If Keycloak has already started with that database, the startup settings
will not add an administrator. Use the [offline administrator recovery
procedure](https://www.keycloak.org/server/bootstrap-admin-recovery) with
Keycloak stopped and the same database configuration.

### Add or bootstrap a Booeluo user

Automated first-run installation provisions the initial application admin in the
`booeluo` realm via the scoped `booeluo-realm-sync` service account:

```bash
python3 -B scripts/securityctl.py provision-admin \
  --username admin \
  --password-file /run/booeluo/secrets/initial-admin.password \
  --client-secret-file /run/booeluo/secrets/keycloak-realm-sync-client.secret
```

The command generates a strong temporary password, writes it atomically (`0600`)
to `--password-file` without printing it, requires a password change on first
login (`UPDATE_PASSWORD`), and assigns `backend-admin` and `platform-admin`.
If the user already exists, credentials and MFA settings are left untouched.

To synchronize OIDC client redirect URIs/secrets without permanent `master`
realm `bootstrap-admin` credentials, run:

```bash
python3 -B scripts/securityctl.py sync-clients \
  --realm-file /path/to/rendered/booeluo-realm.json \
  --client-secret-file /run/booeluo/secrets/keycloak-realm-sync-client.secret
```

For manual additions in the Admin Console, select the **booeluo** realm, then
**Users → Add user**. Open **Credentials** and set an initial password. Before
the first successful sign-in, a Core operator must link the Keycloak identity
to the intended native Core account and give that account its permissions.
Matching usernames do not link accounts.

To let a user administer Backend jobs, assign the `backend-admin` realm role
under **Role mapping**; to administer Core accounts and groups, assign
`platform-admin`.

## OpenBao: sign in with your operator certificate

OpenBao uses a separate login. Its web UI is disabled in this deployment.
You do not need the initial root token. `make up` registers the operator
certificate and revokes the initial root token after checking operator access.

After `make up`, install `curl` and `jq` if needed. Run this in Bash with the three certificate paths from the
[local setup](operations.md#lifecycle-configuration-and-targets). It signs in, lists
the configured secret engines, and signs out. The temporary token stays in
the shell and is not printed, passed as an argument, or saved to a file.
It expires in five minutes if the sign-out request cannot finish.

```bash
(
  set +x
  set -euo pipefail
  bao_url=https://127.0.0.1:18200
  tls=(--noproxy '*' --connect-timeout 3 --max-time 10 --cacert "$SECURITY_VAULT_CA"
       --cert "$SECURITY_VAULT_OPERATOR_CERT" --key "$SECURITY_VAULT_OPERATOR_KEY")
  operator_token=$(curl -q -fsS "${tls[@]}" \
    --json '{"name":"security-operator"}' "$bao_url/v1/auth/cert/login" \
    | jq -er '.auth.client_token | select(type == "string" and length > 0)')
  printf 'X-Vault-Token: %s\n' "$operator_token" \
    | curl -q -fsS "${tls[@]}" --header @- "$bao_url/v1/sys/mounts"
  printf 'X-Vault-Token: %s\n' "$operator_token" \
    | curl -q -fsS "${tls[@]}" --header @- --json '{}' "$bao_url/v1/auth/token/revoke-self"
)
```

The operator policy covers specific maintenance actions. The Booeluo
application needs its own certificate role and permissions.
