# Local Security operations

## Prepare Quadlets

For standalone issuance, managed external certificates or SPIFFE, follow the
[certificate provider setup](pki.md) before rendering these units.

Use a local unprivileged Linux account with a systemd user manager, a supported
rootless Podman/Netavark installation, seccomp and a qualified LSM. These units
bind only `127.0.0.1:18200` (OpenBao mTLS) and `127.0.0.1:18443` (Keycloak
HTTPS, including administration for local operators). PostgreSQL has no
published port. Keep both administration surfaces off the public ingress.
Production separation into distinct OS users and private mTLS routes is a
Distribution responsibility and has not been qualified.

1. Pull pinned images and build the optimized Keycloak image as in the README.
2. Provision separate, owner-only (`0700`) tmpfs directories for **vault**,
   **auth**, and **db**. Place TLS private keys and bootstrap material in
   `0600` files. Account for host swap, hibernation, core dumps and access by
   the authorized host user. Do not use a persistent filesystem for the local
   Keycloak database: the upstream provider can store signing key material in
   PostgreSQL and persistent protection is still unapproved.
3. Populate the runtime directories:
   - **Vault:** `bao.hcl` from [deploy/openbao](../deploy/openbao/bao.hcl),
     `server.crt`, `server.key`, `transport-ca.crt`. The server certificate
     must cover the configured loopback IP. During first initialization, limit
     client CA enrollment to the designated operator certificate.
   - **Auth:** `keycloak.conf` based on the [example](../deploy/keycloak/keycloak.conf.example),
     `server.crt`, `server.key`, `db-ca.crt`, `db-client.crt`,
     `db-client.der` (PKCS#8 private key). The DB client certificate CN is
     `keycloak`. Put [realm.json](../deploy/keycloak/realm.json) in `import/`
     and replace the fixture redirect with the exact qualified Core callback.
     No fixture users or production credentials belong in the realm template.
     Follow [First login](first-login.md#keycloak-sign-in-as-an-administrator)
     to create the temporary administrator before the first start.
   - **DB:** `server.crt` (DNS SAN `security-db`), `server.key`,
     `client-ca.crt`, `pg_hba.conf` from [deploy/postgres](../deploy/postgres),
     an initial random `bootstrap-password` file for image initialization,
     and an owner-only, empty `data/` on tmpfs. App connections are
     certificate-only with hostname and CA verification. The identity DB
     survives service restarts but is lost when the tmpfs is destroyed.
4. Render to an existing empty output directory:

   ```sh
   python3 -B scripts/render-quadlets.py --output "$OUTPUT" \
     --auth-runtime "$AUTH_RUNTIME" --db-runtime "$DB_RUNTIME" \
     --vault-runtime "$VAULT_RUNTIME" --keycloak-image "$(cat "$KEYCLOAK_IID_FILE")"
   QUADLET_UNIT_DIRS="$OUTPUT" systemd-analyze --user --generators=true verify \
     security-openbao.service security-keycloak.service security-db.service
   ```

   Review the resulting units, install via the rootless user's Quadlet
   mechanism, and reload the user manager. Do not enable a separate automatic
   service start that bypasses the unseal wrapper.

## Lifecycle configuration

Set only these nonsecret paths, URLs and fingerprints in the environment
provided to Make. Keep actual secrets in the referenced protected files.

| Variable | Value |
| --- | --- |
| `SECURITY_VAULT_URL` | Default `https://127.0.0.1:18200`. |
| `SECURITY_VAULT_CA` | TLS CA PEM, mode 0600. |
| `SECURITY_VAULT_OPERATOR_CERT`, `SECURITY_VAULT_OPERATOR_KEY` | Exact authorized operator leaf/key, PEM on protected tmpfs. |
| `SECURITY_UNSEAL_DIR` | Defaults to `${XDG_DATA_HOME:-$HOME/.local/share}/booeluo/security/openbao/unseal/`. Must be outside the checkout, 0700, with owner-only files and no symlinks. |
| `SECURITY_GPG_HOME` | Explicit 0700 GnuPG home on tmpfs with an unattended decryption key available; a qualified hardware-backed key or a separately protected source can supply it. |
| `SECURITY_GPG_FINGERPRINT`, `SECURITY_GPG_PUBLIC_KEY` | Exact public recipient fingerprint and a binary `gpg --export` file (0600), containing exactly one public key. Use an OpenPGP encryption subkey supported by OpenBao and GnuPG. |
| `SECURITY_OIDC_ISSUER`, `SECURITY_OIDC_CA` | Expected issuer (default `https://localhost:18443/realms/booeluo`) and CA PEM (0600). |

`make up` starts the installed units, initializes only fresh OpenBao storage,
unseals it and verifies the active vault and OIDC discovery. `make status`
reports each capability and returns nonzero if either is unavailable.
`make unseal` never initializes. `make restart` stops and starts the units,
then restores readiness. `make down` only stops them; it does not delete managed
volumes, networks, databases or keys. Invocations using the same unseal
directory are serialized. Always use the same directory for a deployment.

First startup tests GPG encrypt/decrypt, asks OpenBao to OpenPGP-encrypt all
three Shamir shares in the init response, and records the ciphertext and cluster
ID. Two shares are decrypted in memory for unseal. All are encrypted to one
local recipient for unattended retrieval: this is not a multiparty quorum,
native auto-unseal, or protection against compromise of the authorized host
account. GPG must decrypt non-interactively before service startup can complete;
after host reboot, an approved key source must repopulate tmpfs. Never put an
unprotected GPG private key or its passphrase in persistent files, arguments,
the environment or logs. GPG and Python handle plaintext in memory; host
swap/dump prevention remains necessary.

Bootstrap uses the initial root token only to enable KV v2, PKI and certificate
auth and install the operator and example Backend policies. The operator
certificate login and its read access are verified before root is revoked.
For the operator login command, see [First login](first-login.md#openbao-sign-in-with-your-operator-certificate).
With `SECURITY_VAULT_WORKLOADS`, first bootstrap also creates the configured
certificate roles. It does not issue their certificates or create provider
credentials. See [workload login](pki.md#give-the-workload-access-to-openbao).
A reviewed, separately authorized operator ceremony must establish issuers
and per-workload roles before granting real workloads access. The default audit
device writes to the protected Raft volume; arrange capacity monitoring,
rotation and protected export before unattended operation.

## Interrupted bootstrap, recovery and updates

OpenBao init and local state writes are not atomic together. A durable pending
marker is written before sending init; never delete it to force a retry. Preserve
the Raft volume, all markers, ciphertexts and key source. If the active vault
and completion record agree, a leftover pending marker is harmless. Otherwise
have an authorized operator inspect seal state and cluster identity. No service
command automatically resets a vault, regenerates lost shares or accepts a
mismatched cluster.

If init completed and the encrypted response was lost before the share record
was committed, recover from a verified backup of that cluster and its shares;
without the required shares or an existing authorized recovery method, the data
may be unrecoverable. If shares survived but operator setup did not finish,
use supervised OpenBao unseal and documented generate-root recovery in an
isolated session, complete and verify operator access, and revoke any remaining
bootstrap/recovery root accessors. Reconcile local state only after independent
operator verification. Storage missing with a retained local record requires
restore or an explicit new-instance ceremony. Do not reuse the old record.

Before upgrades, retain the old image digests, quiesce writes and back up Raft,
the encrypted local records and independently protected recovery material.
Restore to an isolated same-version instance and verify issuer/cluster identity,
KV versions, audit and revocation before switching. Do not roll back an image
against a newer storage schema unless the upstream release supports it. The
project has not qualified production backup/restore, HA or unattended host
recovery.
