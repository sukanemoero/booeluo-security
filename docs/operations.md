# Local Security operations

## One-time provisioning vs routine startup

Security separates one-time provisioning from routine lifecycle operations so the
main `booeluo` orchestrator or an operator can automate startup without
overwriting state or credentials:

1. **One-time image build:** Pull pinned base digests and run `make build`.
   This compiles and unit-tests the execution delegation SPI offline, builds
   `localhost/booeluo/security-keycloak:local`, and builds
   `localhost/booeluo/security-step-ca:local`.
2. **One-time PKI and runtime provisioning:** Follow [certificate providers](pki.md)
   to initialize PKI (or stage external certificates) and prepare separate `0700`
   tmpfs runtime directories for **auth**, **db**, and **vault**, plus an
   outside-Git `SECURITY_UNSEAL_DIR` (`0700`) and a tmpfs `SECURITY_GPG_HOME`
   (`0700`).
3. **One-time Quadlet render and install:** Render units for review and install
   them atomically into systemd user Quadlets (below).
4. **Routine startup:** Run `make up`, `make status`, `make logs`, `make unseal`,
   `make restart`, and `make down`.

## Prepare and install Quadlets

Use a local unprivileged Linux account with a systemd user manager, Rootless
Podman/Netavark, seccomp, and enforcing SELinux (or another qualified LSM).
Default bindings are loopback-only: `127.0.0.1:18200` (OpenBao mTLS),
`127.0.0.1:18443` (Keycloak HTTPS), and `127.0.0.1:19000` (optional step-ca).
PostgreSQL publishes no host port. Keep administration surfaces off public
ingress.

Populate the three `0700` tmpfs runtime directories (`0600` private keys):

- **Vault (`--vault-runtime`):** `bao.hcl` (or `bao-pki.hcl` for managed TLS),
  `server.crt`, `server.key`, `transport-ca.crt`. The OpenBao Quadlet keeps a
  read-only container root with a bounded `noexec,nosuid,nodev` tmpfs at `/tmp`
  (`64m`) for transient Raft snapshot staging.
- **Auth (`--auth-runtime`):** `keycloak.conf` from
  [keycloak.conf.example](../deploy/keycloak/keycloak.conf.example), `server.crt`,
  `server.key`, `db-ca.crt`, `db-client.crt`, `db-client.der` (PKCS#8), optional
  `workload-truststore.p12` (built with `keytool -importcert -trustcacerts` for
  `client-x509` execution delegation), and `import/booeluo-realm.json` based on
  [realm.json](../deploy/keycloak/realm.json) with exact Core/API callback URIs
  and operator-provisioned confidential client credentials (never commit secrets
  to Git). Follow [First login](first-login.md#keycloak-sign-in-as-an-administrator)
  for initial admin bootstrap.
- **DB (`--db-runtime`):** `server.crt` (DNS SAN `security-db`), `server.key`,
  `client-ca.crt`, `pg_hba.conf`, random `bootstrap-password`, and empty `data/`
  on tmpfs.

Render to an empty staging directory (supports configurable `--instance`, ports,
persistent Raft host `--vault-storage`, and an optional internal
`--platform-network` shared with Core/Backend):

```sh
KC_ID=$(podman image inspect --format '{{.Id}}' localhost/booeluo/security-keycloak:local)
python3 -B scripts/render-quadlets.py \
  --output "$OUTPUT" \
  --instance "${SECURITY_INSTANCE:-security}" \
  --vault-port 18200 --keycloak-port 18443 \
  --auth-runtime "$AUTH_RUNTIME" --db-runtime "$DB_RUNTIME" --vault-runtime "$VAULT_RUNTIME" \
  --keycloak-image "$KC_ID"
python3 -B scripts/securityctl.py install-quadlets --instance "${SECURITY_INSTANCE:-security}" --from "$OUTPUT"
```

`install-quadlets` validates all units with
`systemd-analyze --user --generators=true verify`, verifies ownership labels so
foreign units or containers are never touched, atomically publishes the managed
symlink under `${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd/<instance>`,
and runs `systemctl --user daemon-reload`. To remove a managed test or retired
instance cleanly (without deleting persistent Raft volumes or unseal records),
run `python3 -B scripts/securityctl.py uninstall-quadlets --instance <name>`.

## Lifecycle configuration and targets

Configure non-secret paths and URLs via environment variables or a non-secret
file referenced by `SECURITY_CONFIG` (parsed strictly without shell evaluation):

| Variable | Value |
| --- | --- |
| `SECURITY_INSTANCE` | Default `security` (`^[a-z][a-z0-9-]{0,47}$`). |
| `SECURITY_CONFIG` | Optional absolute path to a non-secret `KEY=VALUE` file. |
| `SECURITY_VAULT_URL` | Default `https://127.0.0.1:18200`. |
| `SECURITY_VAULT_CA` | TLS CA PEM, mode `0600`. |
| `SECURITY_VAULT_OPERATOR_CERT`, `SECURITY_VAULT_OPERATOR_KEY` | Authorized operator leaf/key on protected tmpfs. |
| `SECURITY_VAULT_WORKLOADS` | Optional protected JSON defining OpenBao workload cert roles. |
| `SECURITY_UNSEAL_DIR` | Defaults to `${XDG_DATA_HOME:-$HOME/.local/share}/booeluo/security/openbao/unseal/`. Outside Git, `0700`, no symlinks. |
| `SECURITY_GPG_HOME` | `0700` tmpfs directory containing the decryption key material. |
| `SECURITY_GPG_FINGERPRINT`, `SECURITY_GPG_PUBLIC_KEY` | Exact recipient fingerprint and binary `gpg --export` (`0600`, single key). |
| `SECURITY_OIDC_ISSUER`, `SECURITY_OIDC_CA` | Expected issuer (default `https://localhost:18443/realms/booeluo`) and CA PEM (`0600`). |
| `SECURITY_READY_TIMEOUT` | Startup wait deadline in seconds (`1..600`, default `90`). |

- `make up` starts each component independently (`db`, `keycloak`, `openbao`, and
  optional `step-ca`/`spiffe`), initializes only fresh OpenBao storage when no
  local unseal record exists, unseals OpenBao, and verifies OpenBao health plus
  Keycloak OIDC discovery and active RS256 JWKS keys.
- `make status` reports each component (`OpenBao`, `IdentityDB`, `Keycloak`, and
  optional `StepCA`/`SpiffeHelper`) separately from `Aggregate: ready|degraded`,
  exiting nonzero when any required component is degraded.
- `make logs` displays `journalctl --user` logs scoped to the instance's units.
- `make unseal` unseals OpenBao only; it never initializes or restarts Keycloak.
- `make restart` stops and restarts the instance units and restores readiness.
- `make down` stops the instance units without deleting persistent storage,
  networks, CA state, or encrypted unseal records.

Components are independently recoverable: stopping OpenBao leaves Keycloak
running; stopping Keycloak leaves OpenBao (unsealed) and step-ca running.

## OpenBao unseal and cold host restart behavior

OpenBao uses a Shamir 2-of-3 threshold with all three shares OpenPGP-encrypted
by OpenBao during first initialization and stored `0600` in
`$SECURITY_UNSEAL_DIR/shares.json` alongside the verified `cluster_id` in
`instance.json`. Plaintext shares and root tokens are never written to disk,
environment variables, process arguments, or logs.

**Cold-restart verification results and limits:**

- **Across `gpg-agent` restarts (warm tmpfs):** Verified that `make unseal`
  decrypts shares non-interactively after `gpgconf --kill gpg-agent` when
  `SECURITY_GPG_HOME` on tmpfs holds an unattended decryption key.
- **After a cold host reboot:** Because `SECURITY_GPG_HOME` is required to reside
  on `tmpfs`, a host reboot clears `SECURITY_GPG_HOME`. `make up` / `make unseal`
  fails closed and explicitly reports that `SECURITY_GPG_HOME` is missing and
  must be repopulated from an approved key provider.
- **Passphrase-protected GPG keys:** Verified that `gpg --pinentry-mode error`
  fails closed after `gpg-agent` stops and reports that interactive unlock or an
  external key provider is required.
- **Conclusion:** Fully unattended cold-boot startup is **not** claimed. Cold
  host recovery requires either an approved external host key-provider service
  repopulating tmpfs (or hardware/KMS auto-unseal) or an operator unlock
  ceremony before running `make up` / `make unseal`.

## Interrupted bootstrap, recovery, and updates

OpenBao init and local record writes are not an atomic transaction. A durable
`bootstrap-pending.json` marker is written before calling `/v1/sys/init`; never
delete it to force a retry. Never reinitialize a vault when storage or local
records are missing or mismatched—`securityctl.py` refuses to reinitialize
existing state and fails closed on tampered, wrong-permission, missing, or
cluster-mismatched records.

For backups, authenticate with the `security-operator` client certificate (no
root token) to capture `GET /v1/sys/storage/raft/snapshot` and encrypt the
snapshot with OpenPGP before storing it outside Git. To restore onto a fresh
same-version instance, initialize temporarily, stream the decrypted snapshot to
`POST /v1/sys/storage/raft/snapshot-force`, restart OpenBao, and unseal using
the original 2-of-3 GPG-encrypted Shamir shares (`cluster_id`, operator
authentication, and KV data are restored and the temporary bootstrap root token
is invalidated).

For interrupted bootstrap, lost shares, or upgrades, preserve the Raft state,
all unseal markers, and encrypted snapshot backups; verify recovery or upgrade
procedures on an isolated same-version instance before switching production
traffic. Multi-node HA clustering and KMS/HSM auto-unseal remain unqualified
release gates.
