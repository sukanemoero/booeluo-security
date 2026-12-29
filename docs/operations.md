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
  `workload-truststore.p12` (built atomically from a validated CA bundle via
  `python3 -B scripts/pki.py build-truststore` for `client-x509` execution
  delegation), and `import/booeluo-realm.json` based on
  [realm.json](../deploy/keycloak/realm.json) with exact Core/API callback URIs
  and operator-provisioned confidential client credentials (never commit secrets
  to Git). Follow [First login](first-login.md#keycloak-sign-in-as-an-administrator)
  for initial admin bootstrap.
- **DB (`--db-runtime`, omitted when `--external-db` is set):** `server.crt`
  (DNS SAN `security-db`), `server.key`, `client-ca.crt`, `pg_hba.conf`, and
  random `bootstrap-password`. Database storage defaults to a persistent named
  Quadlet volume (`--db-storage persistent`); pass `--db-storage tmpfs` only for
  disposable fixtures (using `data/` under `--db-runtime`).

Render to an empty staging directory (supports configurable `--instance`, ports,
persistent Raft host `--vault-storage`, and an optional internal
`--platform-network` shared with Core/Backend with configurable
`--keycloak-alias` and `--vault-alias`, defaulting to `security-keycloak` and
`security-openbao`):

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
| `SECURITY_CONFIG` | Optional absolute path to a non-secret `KEY=VALUE` file (`0600`–`0644`, no symlinks or shell metacharacters). |
| `SECURITY_TRANSPORT_MODE` | `native_tls` (default, direct TLS/mTLS ignoring ambient proxy env) or `explicit_proxy` (strict loopback HTTP CONNECT tunnel, fail-closed with zero direct bypass). |
| `SECURITY_EXPLICIT_PROXY_URL` | Required when `SECURITY_TRANSPORT_MODE=explicit_proxy` and forbidden in `native_tls`. Loopback `http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>` carrying end-to-end TLS/mTLS. |
| `SECURITY_VAULT_URL` | Default `https://127.0.0.1:18200` (loopback required in `native_tls`; HTTPS without path/credentials required in `explicit_proxy`). |
| `SECURITY_VAULT_CA` | TLS CA PEM, mode `0600`. |
| `SECURITY_VAULT_OPERATOR_CERT`, `SECURITY_VAULT_OPERATOR_KEY` | Authorized operator leaf/key on protected tmpfs. |
| `SECURITY_VAULT_WORKLOADS` | Optional protected JSON defining OpenBao workload cert roles, `access` (`read` default or `write_only`), and exact non-overlapping `secret_paths` (or single-segment `providers/+`, no `*` wildcards or traversal). |
| `SECURITY_RECONCILE_PROVIDER_PATHS` | Optional explicit opt-in (`1`) allowing `make up`/`restart` to migrate only the exact recognized two-role `["providers/default"]` workload policy to `["providers/+"]` after verifying cluster identity and shares. Never enabled by `make unseal`, and never widens custom paths, roles, SANs, CAs, or TTLs. |
| `SECURITY_UNSEAL_DIR` | Defaults to `${XDG_DATA_HOME:-$HOME/.local/share}/booeluo/security/openbao/unseal/`. Outside Git, `0700`, no symlinks. |
| `SECURITY_GPG_HOME` | `0700` tmpfs directory containing the decryption key material. |
| `SECURITY_GPG_FINGERPRINT`, `SECURITY_GPG_PUBLIC_KEY` | Exact recipient fingerprint and binary `gpg --export` (`0600`, single key). |
| `SECURITY_OIDC_ISSUER` | Expected OIDC issuer URL (default `https://localhost:18443/realms/booeluo`). |
| `SECURITY_OIDC_DISCOVERY_URL` | Optional explicit HTTPS endpoint for probing discovery/JWKS when Distribution exposes a different public hostname; still verifies `discovery.issuer == SECURITY_OIDC_ISSUER`. |
| `SECURITY_OIDC_CA` | TLS CA PEM for Keycloak discovery/JWKS probes (`0600`). |
| `SECURITY_READY_TIMEOUT` | Startup wait deadline in seconds (`1..600`, default `90`). |
| `SECURITY_BACKEND_SOURCE` | Optional clean pinned `booeluo-backend` checkout for `make test` peer acceptance. |
| `SECURITY_CORE_SOURCE`, `SECURITY_CORE_IMAGE` | Optional clean pinned `booeluo-core` checkout and local image ID for `make test` peer acceptance. |

- `make up` starts each component independently (`db`, `keycloak`, `openbao`, and
  optional `step-ca`/`spiffe`), initializes only fresh OpenBao storage when no
  local unseal record exists, unseals OpenBao, and verifies OpenBao health plus
  Keycloak OIDC discovery and active RS256 JWKS keys.
- `make status` reports each component (`OpenBao`, `IdentityDB`, `Keycloak`, and
  optional `StepCA`/`SpiffeHelper`) with separated **liveness** (`unit`,
  `liveness=up|down`) and **capability readiness** (`capability=ready|unavailable`,
  `sealed`, `jwks_rs256_keys`), transport mode, and `Aggregate: ready|degraded`,
  exiting nonzero when any required component is degraded. Run
  `python3 -B scripts/securityctl.py status --json` for machine-readable
  `schema_version: 1` readiness output for Main `booeluo` orchestration.
- `make logs` displays `journalctl --user` logs scoped to the instance's units.
- `make unseal` unseals OpenBao only; it never initializes, reconciles policies, or restarts Keycloak.
- `make reconcile-workloads` explicitly reconciles OpenBao workload policies and cert roles against `SECURITY_VAULT_WORKLOADS` after verifying `bootstrap_complete`, `cluster_id`, and encrypted shares. Requires an OpenBao instance bootstrapped with an operator policy granting `sys/policies/acl/workload-*` and `auth/cert/certs/*` (pre-v0.2.0 single-role deployments require operator recovery rather than in-place reconciliation).
- `make restart` stops and restarts the instance units and restores readiness.
- `make down` stops the instance units without deleting persistent storage,
  networks, CA state, or encrypted unseal records.

Components are independently recoverable: stopping OpenBao leaves Keycloak
running; stopping Keycloak leaves OpenBao (unsealed) and step-ca running, and
restarting Keycloak restores `Aggregate: ready` without resealing OpenBao.

## Distribution deployment bundle and OCI handoff

Main `booeluo` owns public Caddy ingress, Kuma/Envoy mesh feasibility, host
networking, version locks, and generated configuration. Security does not embed
Caddy, a mesh control plane, or a second orchestrator. A Main `booeluo`
deployment bundle supplies:

- Pinned image digests for PostgreSQL, OpenBao, and built Security images
  (`security-keycloak`, optional `security-step-ca`) referenced in the
  distribution version lock. **GHCR/release packaging is a proposed CI handoff
  only; no images are published from this repository.**
- Separate `0700` runtime directories (`auth`, `db`, `vault`) with validated
  TLS leaves, trust bundles, `keycloak.conf`, `bao.hcl`/`bao-pki.hcl`, and
  operator-provisioned `booeluo-realm.json` client credentials.
- Non-secret `SECURITY_CONFIG` selecting `SECURITY_INSTANCE`,
  `SECURITY_TRANSPORT_MODE` (`native_tls` or `explicit_proxy`),
  `SECURITY_OIDC_ISSUER`, optional `SECURITY_OIDC_DISCOVERY_URL`, and
  `SECURITY_VAULT_WORKLOADS`.
- Explicit one-time provisioning (`render-quadlets.py` + `install-quadlets`)
  separated from routine `make up`/`down`/`restart`/`status`/`logs`/`unseal`.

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
- **Blocker and approved key-provider prerequisites:** Fully unattended cold
  host boot remains an **unresolved blocker** and is **not** claimed. Plaintext
  disk persistence of unseal keys or GPG private keys is forbidden. Before
  claiming unattended cold-boot recovery, operators must provision and qualify
  one of:
  1. An approved host-side key-provider service (for example TPM2-sealed
     `systemd-creds` or a host secret delivery unit running outside containers)
     that repopulates `SECURITY_GPG_HOME` on `tmpfs` (`0700`/`0600`) prior to
     invoking `make up`/`make unseal`, OR
  2. Native OpenBao KMS/HSM auto-unseal qualified under Rootless Podman without
     mounting container engine sockets or persisting plaintext credentials.
  Otherwise, an operator unlock ceremony is required after host reboot.

## Interrupted bootstrap, backup/restore, and rollback

OpenBao init and local record writes are not an atomic transaction. A durable
`bootstrap-pending.json` marker is written before calling `/v1/sys/init`; never
delete it to force a retry. Never reinitialize a vault when storage or local
records are missing or mismatched—`securityctl.py` refuses to reinitialize
existing state and fails closed on tampered, wrong-permission, missing, or
cluster-mismatched records.

### OpenBao encrypted Raft backup, restore, and rollback

1. **Backup:** Authenticate with the `security-operator` client certificate (no
   root token) to capture `GET /v1/sys/storage/raft/snapshot`, encrypt the
   stream immediately with OpenPGP (`gpg --encrypt`), and store the ciphertext
   (`0600`) outside Git alongside `shares.json` and `instance.json`.
2. **Restore / Rollback:** Never overwrite or reset live Raft storage in place.
   Stop the affected OpenBao unit (`make down` or `systemctl --user stop
   <instance>-openbao.service`), preserve the prior Raft directory, provision a
   fresh same-version OpenBao instance, initialize temporarily, stream the
   decrypted snapshot to `POST /v1/sys/storage/raft/snapshot-force`, restart
   OpenBao, and unseal with the original 2-of-3 GPG-encrypted Shamir shares.
   Verify `cluster_id`, `security-operator` certificate login, and KV v2
   metadata versions before switching traffic; the temporary bootstrap root
   token is automatically invalidated by `snapshot-force`.

### Keycloak PostgreSQL encrypted backup, restore, and rollback

1. **Backup:** Quiesce realm administrative mutations (or stop Keycloak for a
   point-in-time snapshot), run `podman exec systemd-<instance>-db pg_dump -U
   postgres keycloak`, pipe directly into `gpg --encrypt` (never writing
   plaintext SQL to persistent disk), and store the encrypted dump (`0600`)
   outside Git.
2. **Restore / Rollback:** Stop `<instance>-keycloak.service`, preserve the
   existing DB data directory, restore the decrypted SQL dump into an isolated
   clean same-version PostgreSQL instance (`psql -U postgres -d keycloak`),
   start the target Keycloak image version, and verify OIDC discovery plus
   active RS256 JWKS keys via `make status` before re-enabling traffic. Never
   automatically reset or drop the Keycloak database during startup.

For interrupted bootstrap, lost shares, or upgrades, preserve the Raft state,
Keycloak DB state, all unseal markers, and encrypted snapshot backups; verify
recovery or upgrade procedures on an isolated same-version instance before
switching production traffic. Multi-node HA clustering and KMS/HSM auto-unseal
remain unqualified release gates.

## OCI image release gate

From a clean checkout of the release commit, review its successful CI run before tagging:

```bash
gh run list --workflow acceptance.yml --commit "$(git rev-parse HEAD)" --status success
# Proceed only after the CI run for HEAD is listed.
git tag v0.2.0
git push origin refs/tags/v0.2.0
```

Release tags and `main` pushes rerun CI before publishing to GHCR.
The publish run summary and `digests` artifact contain immutable image references.
Once `sukanemoero/booeluo` exists, optionally set the Actions secret
`BOOELUO_DISPATCH_TOKEN` with Actions write access there. Its
`update-images-lock.yml` must accept `source_repository` and `source_run_id`.
