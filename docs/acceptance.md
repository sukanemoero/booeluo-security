# Acceptance evidence

Local qualification ran on Linux/amd64 with Rootless Podman 5.8.11, Netavark,
cgroup v2, seccomp, and **enforcing SELinux**.
The Security baseline was `64ff9ba134c5bdd7514b5785537bc87bd554a824` on `dev`.
The Core reference checkout was clean at `f73a7716c9021d024eee17ece14d021d39dcf2ab`
(unmodified). Tests used unique fixture names, isolated internal bridges,
dynamic loopback ports, generated TLS material, and tmpfs runtime storage.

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
| SPIFFE Helper | `ghcr.io/spiffe/spiffe-helper@sha256:3102c3c6c6800be9efe104c1a928323245f04ee4ebbdb2c96cee633bae821ee9` |
| Disposable Core (`f73a7716`) | `96e64b4d756585132aac65278dc522ae26d900b978ce4908430908f54f20c127` |

## Unified acceptance run

Command executed:

```sh
make build
SECURITY_TMPDIR=/tmp \
  SECURITY_CORE_SOURCE=/tmp/booeluo-core-f73a7716 \
  SECURITY_CORE_IMAGE="$(cat /tmp/booeluo-core-f73a7716.iid)" \
  make test
```

Result: **PASS (exit 0, 3m21s)** — **7 pure-Java SPI unit test groups** (run
during `make build`) plus **90 live executable checks** across three suites:

- **Security suite (`tests/acceptance.py`):** 53 passing checks.
- **PKI suite (`tests/pki_acceptance.py`):** 16 passing checks.
- **Core interoperability suite (`tests/core_acceptance.py`):** 21 passing checks.

### Gate matrix

| Gate | Status | Verified evidence | Remaining limits / gates |
| --- | --- | --- | --- |
| API tokens (RFC 9068) | Verified | Real Keycloak `core-api-client` issues RS256 `at+jwt` tokens (2048–4096-bit RSA JWKS modulus verified) with explicit `client_id`, exact single `aud=core-api`, `jti`, `sub`, `<= 300s` TTL, and scoped authorization (`core.registry.read`, `core.registry.use`, `core.execution.delegate`). Accepted by real Core `f73a7716`; browser tokens (`typ=JWT`, no `client_id`) and wrong-scope/wrong-aud/tampered/expired/unknown-key tokens rejected (`401`). | Core offline JWT validation still uses a bounded 60s JWKS cache; immediate distributed revocation requires Core wiring back-channel logout or online introspection. |
| Execution delegation | Verified (with test workload) | Narrowly scoped Keycloak SPI (`ExecutionDelegationGrantType`) compiled with `-Xlint:all -Werror` and unit-tested (`ExecutionDelegationValidatorTest`, 7 groups). Verified live with an mTLS (`client-x509` + exact SPIFFE URI SAN) test Backend workload: enforces `booeluo.execution.required.acr=aal2` by default (password-only `aal1` denied with `insufficient_user_authentication`), disables `client_credentials` and generic RFC 8693 `token-exchange`, issues `<= 60s` RS256 `at+jwt` grant binding `aud=core-execution`, `client_id=core-backend-execution`, `scope=core.registry.execute`, unique `jti`, `core_resource_id`, `core_revision_id`, `core_job_id`, `act.sub`, `acr=aal2`, and records `TOKEN_EXCHANGE` audit events with job context and workload identity without logging raw tokens. Redeemed live by Core `f73a7716` (`200`), replay rejected (`409`), 6-way concurrent redemption yields `1x200` / `5x409`, unauthorized user and non-active revision denied (`404`), missing/wrong mTLS cert, unauthorized clients, wrong subject tokens, claim injection, grant chaining, disabled signing keys, and logged-out user sessions all rejected. | Real Backend service is not yet implemented; interoperability used a narrowly scoped test workload. Real Backend retry/reconciliation testing remains deferred until Backend exists. |
| Identity security | Partial | Verified live: RFC 9207 `iss`, S256 PKCE, ID token verification, refresh token rotation and reuse denial, WebAuthn/passkey user-verification and recovery required-action realm policies, denial of `acr_values=aal2` before MFA enrollment, real TOTP enrollment (`CONFIGURE_TOTP`), non-reusable TOTP replay rejection, `aal1 -> aal2` step-up upgrade, real recovery-code enrollment (`CONFIGURE_RECOVERY_AUTHN_CODES`), `aal2` recovery after lost TOTP, single-use recovery-code replay rejection, authenticated RFC 7662 introspection with audience isolation (`core-api`), Admin session termination flipping introspection `active=false`, real RS256-signed RFC 8962 back-channel `logout_token` delivery over verified TLS, RFC 7009 token revocation, and live RS256 signing-key rotation with Core JWKS refresh. | No graphical browser or physical WebAuthn/FIDO2 hardware authenticator test; interactive passkey browser UX remains a manual verification gate. Core does not yet expose a back-channel logout consumer. |
| OpenBao & workload auth | Partial | Verified live: production-mode TLS-only mTLS OpenBao with Shamir 2-of-3 encrypted shares, exact URI SAN + CA cert-role binding, least-privilege KV v2, version-pinned retrieval, credential rotation and soft-deleted version failure handling, denial of cross-workload access, explicit denial of AI provider secrets to Core and Frontend roles, token renewal/expiry/revocation, bootstrap root retirement, secret-free logs/args/env, HMAC audit log, restart/unseal Raft persistence, and encrypted Raft snapshot backup (`security-operator` cert, no root token, GPG-encrypted) plus live restore (`snapshot-force`) onto a fresh instance unsealed with the original 2-of-3 GPG-encrypted Shamir shares. | Multi-node HA clustering and KMS/HSM auto-unseal remain unqualified. |
| PKI & transport security | Partial | Verified live: standalone `step-ca` idempotent init without mounting offline root key, hardened non-root CA, client/server issuance and rekey after CA restart, CA outage keeping prior generation, server leaf rotation + OpenBao `SIGHUP` fresh TLS handshake, external-file validation and expiry/mismatch/SAN rejection, **CA rotation trust overlap** (fresh mTLS handshakes accepted from both old and new issuers, then old-CA rejection after retirement), live OpenBao mTLS rejection of expired client certificates signed by the trusted CA, OpenBao PKI CRL revocation enforced in both OpenSSL and live CRL-checking mTLS handshakes, and Quadlet validation across all three modes with silent-fallback rejection. | **Blocked:** Live SPIRE Agent/Server attestation and SVID renewal (no qualified rootless SPIRE Agent environment; pinned SPIFFE Helper image reports `0.11.0-dev-unk`). Deployment-side OCSP/CRL enforcement across external consumers remains open. |
| Lifecycle & unseal | Partial | Verified live: `make build`, `make test`, `SECURITY_CONFIG` fail-closed validation (shell injection, unknown keys, unsafe modes, symlinks), foreign Quadlet destination ownership guard, `securityctl.py install-quadlets`/`uninstall-quadlets`, and end-to-end `make up` (initial and repeated), `make status`, `make logs`, `make down`, `make restart`, and `make unseal` against an isolated `systemd --user` instance with enforcing SELinux. Verified persistent Raft cluster ID across `down`/`up`/`restart`, per-component vs aggregate readiness reporting, independent component outage/recovery (stopping OpenBao leaves Keycloak running; stopping Keycloak leaves OpenBao running and unsealed; `SuccessExitStatus=143`), fail-closed corrupted/missing/unsafe/interrupted unseal state, and cold-restart GPG checks (unattended tmpfs key works after `gpg-agent` kill; missing tmpfs `SECURITY_GPG_HOME` and passphrase-locked keys both fail closed with explicit diagnostics). | Cold host reboots clear `tmpfs` (`SECURITY_GPG_HOME`); unattended cold-boot startup is **not** claimed and requires an approved external host key-provider or KMS/HSM auto-unseal. |
| Runtime security | Partial | Verified live under enforcing SELinux on both fixture containers and actual systemd-launched Quadlet containers (`openbao`, `db`, `keycloak`): Rootless Podman only, non-root UIDs, zero effective capabilities, `no-new-privileges`, seccomp, read-only container roots (with bounded `noexec,nosuid,nodev` `/tmp` tmpfs), bounded CPU/memory/PID limits, loopback-only host bindings, no socket mounts, private DB bridge with no IPv4 default route. | Cross-user OS isolation, vulnerability scanning / signed release provenance, and production capacity sizing remain open. |

A `podman stats --no-stream` sample during the unified run recorded:
- OpenBao: `53.95 MB`, 8 PIDs
- PostgreSQL: `104.4 MB`, 9 PIDs
- Keycloak (with SPI): `572.1 MB`, 45 PIDs

## Core

To rerun the Core interoperability checks independently, prepare a clean
disposable checkout of `booeluo-core` at `f73a7716c9021d024eee17ece14d021d39dcf2ab`
(separate from any preview deployment), build its image with the reviewed Ruby
and Node digests from its workflow, and invoke:

```sh
CORE_SHA=f73a7716c9021d024eee17ece14d021d39dcf2ab
RUBY_IMAGE=docker.io/library/ruby@sha256:f27392919e908fcde59839b4d2f126e520a27a27318266d58c332d4e6c59bdef
NODE_IMAGE=docker.io/library/node@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
podman pull "$RUBY_IMAGE"
podman pull "$NODE_IMAGE"
podman build --pull=never --security-opt=no-new-privileges \
  --build-arg "RUBY_IMAGE=$RUBY_IMAGE" --build-arg "NODE_IMAGE=$NODE_IMAGE" \
  --label "org.opencontainers.image.revision=$CORE_SHA" \
  --iidfile /tmp/security-core.iid -f "$CORE_SOURCE/Containerfile" "$CORE_SOURCE"
SECURITY_TMPDIR=/tmp SECURITY_CORE_SOURCE="$CORE_SOURCE" \
  SECURITY_CORE_IMAGE="$(cat /tmp/security-core.iid)" make test
```
