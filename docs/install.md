# Booeluo Security — Standalone Installation (Rootless Podman)

## Prerequisites
- Linux with Rootless Podman (`podman info --format '{{.Host.Security.Rootless}}'` -> `true`)
- `podman` >= 5.x, `systemd --user` (Quadlet), `make`, `python3` >= 3.10, `openssl`, `gpg`, `keytool`
- Pulled pinned base images (see `README.md`)

## 1. Configure
Prepare `0700` runtime directories outside the Git tree (e.g., `/var/lib/booeluo-security/` or `$XDG_DATA_HOME/booeluo/security/`) and a non-secret config file referenced by `SECURITY_CONFIG` (`0600`):

```bash
mkdir -p -m 0700 "$HOME/.local/share/booeluo/security"/{auth,auth/import,db,vault,unseal,gpg}
cp deploy/keycloak/keycloak.conf.example "$HOME/.local/share/booeluo/security/auth/keycloak.conf"
cp deploy/keycloak/realm.json "$HOME/.local/share/booeluo/security/auth/import/booeluo-realm.json"
cp deploy/postgres/pg_hba.conf "$HOME/.local/share/booeluo/security/db/pg_hba.conf"
cp deploy/openbao/bao.hcl "$HOME/.local/share/booeluo/security/vault/bao.hcl"
```

| Variable / Flag | Default | Notes |
| --- | --- | --- |
| `--db-storage` | `persistent` | `persistent` (named PG17 volume) or `tmpfs` (disposable CI) |
| `--external-db` | off | Skip managed `security-db`; configure `db-url` in `keycloak.conf` (`sslmode=verify-full`) |
| `SECURITY_INSTANCE` | `security` | Quadlet instance prefix |
| `SECURITY_VAULT_URL` | `https://127.0.0.1:18200` | Loopback HTTPS mTLS |
| `SECURITY_OIDC_ISSUER` | `https://localhost:18443/realms/booeluo` | Loopback HTTPS |
| `SECURITY_UNSEAL_DIR` | `$XDG_DATA_HOME/booeluo/security/openbao/unseal` | Encrypted Shamir shares (`0700`) |
| `SECURITY_GPG_HOME` | *(required)* | Protected `0700` directory outside Git (`SECURITY_GPG_REQUIRE_TMPFS=1` requires tmpfs for this directory and the passphrase file) |
| `SECURITY_GPG_PASSPHRASE_FILE` | *(optional)* | `0600` file outside Git for unattended local decrypt |

> Security note: storing encrypted unseal shares + local GPG material on host storage protects against accidental leaks, not compromise of the owning Linux account. Keycloak runs Liquibase migrations on first start; use separate `migrator` vs `runtime` roles when targeting an external PostgreSQL instance.

## 2. TLS Certificates
Place cert files (`0600` private keys, mounted read-only):
- `ca.crt` — trusted Root CA bundle (`SECURITY_VAULT_CA`, `SECURITY_OIDC_CA`)
- `auth/server.crt` / `auth/server.key` — Keycloak server cert (SAN: `127.0.0.1`, `localhost`, `security.local`)
- `auth/db-ca.crt`, `auth/db-client.crt`, `auth/db-client.der` — Keycloak -> PostgreSQL mTLS client cert (CN `keycloak`)
- `auth/workload-truststore.p12` — PKCS#12 truststore with the CA of peer client certificates (`python3 -B scripts/pki.py build-truststore`; needs `keytool`). Required when Frontend or Backend connects with a client certificate, and for `client-x509` execution delegation; enable the `https-trust-store-*` lines in `keycloak.conf`. Without it, Keycloak refuses their TLS connections
- `db/server.crt` / `db/server.key`, `db/client-ca.crt` — managed PG17 TLS (server SAN `security-db`; omitted with `--external-db`)
- `db/bootstrap-password` — random PostgreSQL superuser password (`0600`; omitted with `--external-db`)
- `vault/server.crt` / `vault/server.key`, `vault/transport-ca.crt` — OpenBao mTLS server + client CA

## 3. Install & Start
```bash
# 1) Build local Keycloak (with execution-delegation SPI) and step-ca images
make build

# 2) Render Quadlet units (add --external-db to skip managed security-db)
OUT=$(mktemp -d)
KC_ID=$(podman image inspect --format '{{.Id}}' localhost/booeluo/security-keycloak:local)
python3 -B scripts/render-quadlets.py \
  --output "$OUT" --instance security \
  --db-storage persistent \
  --vault-port 18200 --keycloak-port 18443 \
  --auth-runtime "$HOME/.local/share/booeluo/security/auth" \
  --db-runtime "$HOME/.local/share/booeluo/security/db" \
  --vault-runtime "$HOME/.local/share/booeluo/security/vault" \
  --keycloak-image "$KC_ID"

# 3) Install Quadlets and start (initializes fresh OpenBao and unseals)
python3 -B scripts/securityctl.py install-quadlets --instance security --from "$OUT"
SECURITY_CONFIG=/path/to/security.env make up
```

## 4. Verify
```bash
# Combined status (exit 0 when ready)
SECURITY_CONFIG=/path/to/security.env make status

# Keycloak OIDC discovery
curl --fail --cacert /path/to/ca.crt https://localhost:18443/realms/booeluo/.well-known/openid-configuration

# OpenBao health (mTLS)
curl --fail --cacert /path/to/ca.crt --cert /path/to/operator.crt --key /path/to/operator.key \
  https://127.0.0.1:18200/v1/sys/health
```
Expected: HTTP `200`, `initialized: true`, `sealed: false`, and `Aggregate: ready`.

## 5. Connect to Peer Services
Export public CA bundle (never private keys) and peer endpoints:
```bash
SECURITY_CONFIG=/path/to/security.env python3 -B scripts/securityctl.py export-trust --output /path/to/shared/ca.crt
```

| Peer | Endpoint / Identity | Example |
| --- | --- | --- |
| Core / Backend / Frontend | OIDC Issuer (exact match; set by `hostname` in `keycloak.conf`) | `https://localhost:18443/realms/booeluo` |
| Backend | OpenBao KVv2 | `https://127.0.0.1:18200` (`kv/data/providers/<name>`) |
| Backend workload SAN | Execution delegation & OpenBao | `spiffe://security.example.internal/workload/backend` |

## 6. Lifecycle
```bash
SECURITY_CONFIG=/path/to/security.env make status    # Health and seal state (no secrets printed)
SECURITY_CONFIG=/path/to/security.env make unseal    # Unseal OpenBao using encrypted Shamir shares
SECURITY_CONFIG=/path/to/security.env make restart   # Restart without deleting data
SECURITY_CONFIG=/path/to/security.env make down      # Stop units; preserves persistent volumes and external DBs
```

## More Details
- Contracts & token schemas: [docs/contracts.md](contracts.md)
- Operations, backup & recovery: [docs/operations.md](operations.md)
- PKI & workload certificates: [docs/pki.md](pki.md)
- First login: [docs/first-login.md](first-login.md)
