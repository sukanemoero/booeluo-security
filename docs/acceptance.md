# Acceptance evidence

Local qualification ran on Linux/amd64 with Rootless Podman 5.8.11, Netavark,
cgroup v2, seccomp, **enforcing SELinux**, Python 3.14, OpenSSL, GnuPG,
`keytool`, and offline Go 1.27.4 (`GOPROXY=off`).

- **Branch:** `integration/four-service-mesh`
- **Baseline SHA (reproduced live):** `b5a4b44693b4409b721bcfd007b7790fc054bb62`
- **Verified implementation SHA:** `a43588f09e86df050665ea2c9d6431d625b130f7`
- **Pinned Core checkout (clean disposable):** `f73a7716c9021d024eee17ece14d021d39dcf2ab`
- **Pinned Backend checkout (clean disposable):** `8603d00153e7bba30f559b9ec20da25fe8ebc188b7281b012dae1c715d54c2ac`
- **Pinned Frontend checkout (contract review only):** `6235122d1ce23f1cc286bcf5a72119ae132906d0c88ee7bf87b2625f9579594d`

Tests used unique fixture names, isolated internal bridges, dynamic loopback
ports, generated TLS material, and tmpfs runtime storage. No peer repository
was modified.

## Pinned images and built artifacts

| Image | Immutable digest / local image ID |
| --- | --- |
| Keycloak 26.8.4 base | `quay.io/keycloak/keycloak@sha256:7cc5baee489034dfc342026693464fb19fb184b40322e312fd4f63673452a276` |
| Eclipse Temurin JDK 21 (SPI build stage only) | `docker.io/library/eclipse-temurin@sha256:2537ea1d5dea808ac260397dccf99d1c98b386677bb316a7c8554c504d232645` |
| Optimized Keycloak image (with SPI + `--https-client-auth=request`) | `localhost/booeluo/security-keycloak:local` (`624b85a2c0b6ca00b59228306ebc57b5e2aab372d185fed0106356b253ee445f`) |
| OpenBao 2.7.4 | `docker.io/openbao/openbao@sha256:e4041d79e8d97bb94101afcaf3aee114717f4173ca2c68576ef6c815aaa5475f` |
| PostgreSQL 17.12 | `docker.io/library/postgres@sha256:c971265bf9c7e0a53d124a8d1d08ec8ced4d51476eba8ae119301a925f8b83f5` |
| step-ca 0.31.0 base | `docker.io/smallstep/step-ca@sha256:40a24695771024b747e556e82527c5a3e1a8064d5b0f88814a2b008d5f4b5d7b` |
| Unprivileged step-ca image | `localhost/booeluo/security-step-ca:local` (`36795b9adce1463a06625b209740811c138aa85431997858fc59fbeb00c0d2f2`) |
| SPIFFE Helper (unqualified; not pulled/run live) | `ghcr.io/spiffe/spiffe-helper@sha256:3102c3c6c6800be9efe104c1a928323245f04ee4ebbdb2c96cee633bae821ee9` |
| Disposable Core (`f73a7716`) | `96e64b4d756585132aac65278dc522ae26d900b978ce4908430908f54f20c127` |

## Baseline reproduction (`b5a4b446`)

```sh
unset DOCKER_HOST CONTAINER_HOST CONTAINER_CONNECTION
make build
SECURITY_TMPDIR=/tmp \
  SECURITY_CORE_SOURCE=/tmp/security-core-f73a7716 \
  SECURITY_CORE_IMAGE=96e64b4d756585132aac65278dc522ae26d900b978ce4908430908f54f20c127 \
  make test
```

Result: **PASS (exit 0, 3m36s)** — **7 Java SPI unit test groups** plus
**90 passed / 0 failed** live checks (`tests/acceptance.py`: 53,
`tests/pki_acceptance.py`: 16, `tests/core_acceptance.py`: 21).

## Final unified acceptance run (`a43588f0`)

```sh
unset DOCKER_HOST CONTAINER_HOST CONTAINER_CONNECTION
make build
SECURITY_TMPDIR=/tmp \
  SECURITY_CORE_SOURCE=/tmp/security-core-f73a7716 \
  SECURITY_CORE_IMAGE=96e64b4d756585132aac65278dc522ae26d900b978ce4908430908f54f20c127 \
  SECURITY_BACKEND_SOURCE=/tmp/security-backend-8603d00 \
  make test
```

Result: **PASS (exit 0, 4m34s)** — **7 pure-Java SPI unit test groups** (run
offline during `make build`) plus **110 passed / 0 failed** live checks across
four suites:

| Suite | Scope / classification | Passed | Failed |
| --- | --- | ---: | ---: |
| `tests/acceptance.py` | Fixture + live `systemd --user` Quadlet lifecycle, Vault, Identity, explicit proxy | 58 | 0 |
| `tests/pki_acceptance.py` | Fixture + standalone step-ca, external-file, CA overlap, truststore, Quadlet renderer | 18 | 0 |
| `tests/core_acceptance.py` | **Real peer integration** vs pinned `booeluo-core@f73a7716` | 21 | 0 |
| `tests/backend_acceptance.py` | **Real peer integration** vs pinned `booeluo-backend@8603d00` + `booeluo-core@f73a7716` | 13 | 0 |

### Gate matrix

| Gate | Status | Verified evidence (fixture vs real peer) | Remaining blockers / open gates |
| --- | --- | --- | --- |
| API tokens (RFC 9068) | Verified (Core + Backend peers; Frontend client auth fixture) | Real Keycloak `core-api-client` issues RS256 `at+jwt` tokens (2048–4096-bit RSA JWKS modulus verified) with explicit `client_id`, exact single `aud=core-api`, `jti`, `sub`, `<= 300s` TTL, supporting both `client_secret_basic` (matching `booeluo-frontend@6235122` `OidcBffClient`) and `client_secret_post`. Accepted by real Core `f73a7716`; browser tokens (`typ=JWT`, no `client_id`), wrong-scope/wrong-aud/tampered/expired/unknown-key tokens rejected (`401`). Real Backend `OIDCVerifier` (`8603d00`, `aud=backend-api`) rejects `core-api`, `core-execution`, and browser ID tokens live. | Dedicated `frontend-gateway` client and `backend-api` audience/scope freeze remain coordinated peer proposals pending Core/Backend/Frontend sign-off (see [contracts](contracts.md#coordinated-peer-contract-proposals-pending-freeze)). Core `f73a7716` caches JWKS up to 60s and does not yet wire back-channel logout or online introspection. |
| Execution delegation | Verified (real Backend `8603d00` + real Core `f73a7716`) | Narrowly scoped Keycloak SPI (`ExecutionDelegationGrantType`, `-Xlint:all -Werror`, 7 Java unit groups) verified live against **real** `booeluo-backend@8603d00` (`securityclient.DelegationClient` + `coreclient.Client`) and **real** `booeluo-core@f73a7716`: enforces `booeluo.execution.required.acr=aal2`, disables `client_credentials` and generic RFC 8693 `token-exchange`, issues `<= 60s` RS256 `at+jwt` grant binding `aud=core-execution`, `client_id=core-backend-execution`, `scope=core.registry.execute`, unique `jti`, `core_resource_id`, `core_revision_id`, `core_job_id`, `act.sub`, `acr=aal2`, and audits `TOKEN_EXCHANGE` without logging tokens. Negative checks verified live: password-only `aal1` denied (`insufficient_user_authentication`), wrong SPIFFE SAN cert, untrusted CA cert, unauthorized client, wrong subject token types, claim injection (`sub`/`actor`/`aud`/`scope`/`exp`/`jti`), grant chaining, genuinely expired Keycloak-signed `aal2` subject token, disabled user (`enabled=false`), logged-out user session, disabled signing key, unauthorized user (`404`), non-active revision (`404`), replay (`409`), and 6-way concurrent redemption (`1x200` / `5x409`). End-to-end 3-service chain (`Backend -> Keycloak -> Core -> OpenBao`) verified live. | Full Backend worker/job queue runtime under multi-service mesh deployment remains a Main `booeluo` integration gate. |
| Identity security | Partial | Verified live: RFC 9207 `iss`, S256 PKCE, ID token verification, `client_secret_basic` exchange + refresh token rotation + reuse denial + RFC 7009 revocation, WebAuthn/passkey user-verification and recovery required-action realm policies, denial of `acr_values=aal2` before MFA enrollment, real TOTP enrollment (`CONFIGURE_TOTP`), non-reusable TOTP replay rejection, `aal1 -> aal2` step-up, real recovery-code enrollment (`CONFIGURE_RECOVERY_AUTHN_CODES`), `aal2` recovery after lost TOTP + single-use replay rejection, authenticated RFC 7662 introspection with audience isolation (`core-api`), Admin session termination flipping introspection `active=false`, RS256-signed RFC 8962 back-channel `logout_token` delivery over verified TLS, live RS256 signing-key rotation with Core JWKS refresh, and encrypted Keycloak PostgreSQL `pg_dump` backup verification. | No graphical browser or physical WebAuthn/FIDO2 hardware authenticator test; interactive passkey browser UX remains a manual verification gate. |
| OpenBao & workload auth | Verified (real Backend `8603d00` + fixtures) | Verified live with **real** `booeluo-backend@8603d00` (`securityclient.OpenBaoClient` + `peertls.Reloader`) against `securityctl.py`-bootstrapped OpenBao 2.7.4: Shamir 2-of-3 GPG-encrypted shares, exact SPIFFE URI SAN + CA cert-role binding, exact non-overlapping `secret_paths` (`providers/backend_provider_v1`, rejecting wildcards/traversal/cross-role overlap), version-pinned KV v2 retrieval (`?version=1`/`2`), operator soft-delete without root token and clean `ErrSecretVersionMissing` handling, secret cross-access denial (Backend denied `core-meta`/`frontend-meta`; Core and Frontend certs denied Backend role and provider secrets; rogue CA denied), token renewal/expiry/revocation, bootstrap root retirement, secret-free logs/args/env, HMAC audit log, encrypted Raft snapshot backup (`security-operator` cert, GPG-encrypted) + live `snapshot-force` restore onto a fresh instance unsealed with original 2-of-3 shares. | **Real-peer note:** OpenBao 2.7.4 returns HTTP `400` on `auth/cert/login` role mismatch; `booeluo-backend@8603d00` fails closed under `ErrSecurityUnavailable` rather than `ErrSecretDenied` (non-blocking; recorded for Backend follow-up). Core `credential_version` field (OpenAPI v1.2), multi-node HA clustering, and KMS/HSM auto-unseal remain open. |
| PKI & transport security | Partial | Verified live: standalone `step-ca` idempotent init without mounting offline root key, hardened non-root CA, client/server issuance and rekey after CA restart, CA outage keeping prior generation, server leaf rotation + OpenBao `SIGHUP` fresh TLS handshake (including live reload inside a running `booeluo-backend@8603d00` `peertls.Reloader` process), dual DNS+IP server SAN validation with wildcard and URI-mixed rejection, **OpenBao and Keycloak (`pki.py build-truststore`) CA rotation trust overlap** (both old-CA and new-CA workload certs succeed during overlap; old-CA certs rejected after retirement), live OpenBao mTLS rejection of expired client certs, OpenBao PKI CRL revocation in OpenSSL and live CRL-checking mTLS handshakes, **separate `native_tls` vs `explicit_proxy` tests** (both `securityctl.py` and real `booeluo-backend@8603d00` verified end-to-end TLS/mTLS over a loopback HTTP CONNECT fixture and verified **fail-closed with zero direct bypass** when the proxy stops), and Quadlet generator validation across all modes and `--platform-network` aliases with silent-fallback rejection. | **Blocked:** Live SPIRE Agent/Server attestation and SVID renewal (no qualified rootless SPIRE Agent environment; pinned `spiffe-helper` image reports `0.11.0-dev-unk`). **Not qualified:** Kuma/Envoy mesh and cross-user Rootless Podman networking (owned by Main `booeluo`; loopback CONNECT fixture is client no-bypass proof only, not mesh qualification). |
| Lifecycle & unseal | Partial | Verified live under enforcing SELinux with isolated `systemd --user` Quadlets: `make build`, `make test`, `SECURITY_CONFIG` fail-closed validation, foreign Quadlet destination ownership guard, `install-quadlets`/`uninstall-quadlets`, `make up` (initial and repeated), `make status`, machine-readable `status --json` separating liveness vs capability readiness, `make logs`, `make down`, `make restart`, `make unseal`, persistent Raft `cluster_id`, independent OpenBao outage + `make unseal` recovery without restarting Keycloak, independent Keycloak outage + restart recovery without resealing OpenBao, fail-closed corrupted/missing/unsafe/interrupted unseal state, and cold-restart GPG checks (`gpg-agent` kill succeeds on warm tmpfs; missing tmpfs `SECURITY_GPG_HOME` and passphrase-locked keys both fail closed with explicit diagnostics). | **Blocked:** Cold host reboots clear `tmpfs` (`SECURITY_GPG_HOME`). Unattended cold-boot startup is **not** claimed and requires an approved host key-provider service or KMS/HSM auto-unseal (see [operations](operations.md#openbao-unseal-and-cold-host-restart-behavior)). |
| Runtime security | Partial | Verified live under enforcing SELinux on both fixture containers and actual systemd-launched Quadlet containers (`openbao`, `db`, `keycloak`): Rootless Podman only, non-root UIDs, zero effective capabilities, `no-new-privileges`, seccomp, read-only container roots (with bounded `noexec,nosuid,nodev` `/tmp` tmpfs), bounded CPU/memory/PID limits, loopback-only host bindings, no socket mounts, private DB bridge with no IPv4 default route. | Cross-user OS isolation, vulnerability scanning / signed OCI release provenance, and production capacity sizing remain open. |

A `podman stats --no-stream` sample during the final unified run recorded:
- OpenBao: `52.43 MB`, 7 PIDs
- PostgreSQL: `106.9 MB`, 9 PIDs
- Keycloak (with SPI): `581.1 MB`, 45 PIDs

## Migration and rollback

See [backup, restore, and rollback](operations.md#interrupted-bootstrap-backuprestore-and-rollback)
for OpenBao encrypted Raft snapshot backup/restore (`snapshot-force` with
original 2-of-3 GPG-encrypted Shamir shares) and Keycloak PostgreSQL encrypted
`pg_dump` backup/restore. Neither service resets databases or regenerates keys
automatically on startup.

## Peer interoperability

To rerun the pinned Core (`f73a7716`) and Backend (`8603d00`) interoperability
suites locally (using clean disposable checkouts separate from any preview
deployment):

```sh
CORE_SHA=f73a7716c9021d024eee17ece14d021d39dcf2ab
BACKEND_SHA=8603d00153e7bba30f559b9ec20da25fe8ebc188b7281b012dae1c715d54c2ac
RUBY_IMAGE=docker.io/library/ruby@sha256:f27392919e908fcde59839b4d2f126e520a27a27318266d58c332d4e6c59bdef
NODE_IMAGE=docker.io/library/node@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
podman pull "$RUBY_IMAGE"
podman pull "$NODE_IMAGE"
podman build --pull=never --security-opt=no-new-privileges \
  --build-arg "RUBY_IMAGE=$RUBY_IMAGE" --build-arg "NODE_IMAGE=$NODE_IMAGE" \
  --label "org.opencontainers.image.revision=$CORE_SHA" \
  --iidfile /tmp/security-core.iid -f "$CORE_SOURCE/Containerfile" "$CORE_SOURCE"
unset DOCKER_HOST CONTAINER_HOST CONTAINER_CONNECTION
SECURITY_TMPDIR=/tmp \
  SECURITY_CORE_SOURCE="$CORE_SOURCE" \
  SECURITY_CORE_IMAGE="$(cat /tmp/security-core.iid)" \
  SECURITY_BACKEND_SOURCE="$BACKEND_SOURCE" \
  make test
```
