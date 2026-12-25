# Security contracts

## Components

| Component | Decision and license |
| --- | --- |
| [Keycloak 26.8.4](https://www.keycloak.org/server/containers) | Selected IdP and token authority. Provides public-client S256 PKCE browser SSO, native RFC 9068 `at+jwt` API tokens, native TOTP/WebAuthn/passkey/recovery policies, LoA/ACR step-up (`aal1`/`aal2`), refresh rotation, RS256 JWKS rotation, RFC 7009 revocation, RFC 7662 introspection, RFC 8962 back-channel logout, and `client-x509` workload auth. Extended with one narrowly scoped `OAuth2GrantType` SPI (`booeluo-execution-delegation.jar`) for job-bound execution grants. Apache-2.0. |
| [OpenBao 2.7.4](https://openbao.org/docs/) | Selected secrets and application PKI authority. Provides KV v2, native certificate auth, PKI, HMAC audit, TLS-only listener, and encrypted integrated Raft storage. MPL-2.0. |
| [PostgreSQL 17.12](https://www.postgresql.org/) | Dedicated identity database for Keycloak over mTLS (`verify-full`, cert auth only). PostgreSQL License. |
| [step-ca 0.31.0](https://smallstep.com/docs/step-ca/configuration/) | Optional standalone application CA for workload and service certificates. Apache-2.0. |

All runtime and build-stage images are pinned by immutable Linux/amd64 SHA-256
digest (see [acceptance evidence](acceptance.md)). The Keycloak build stage
uses a pinned Eclipse Temurin JDK 21 image (`--network=none`) solely to compile
and unit-test the SPI against Keycloak's own JARs; no build tools ship in the
runtime image.

## Client and token separation

Peer contracts were reviewed against pinned revisions without modifying peer
repositories:

| Peer | Repository | Pinned revision | Reviewed contracts |
| --- | --- | --- | --- |
| Core | `sukanemoero/booeluo-core` | `f73a7716c9021d024eee17ece14d021d39dcf2ab` | `docs/core/contracts.md`, `docs/core/openapi.yml` (v1.1.0), `deploy/core/core.env.example` |
| Backend | `sukanemoero/booeluo-backend` | `8603d00153e7bba30f559b9ec20da25fe8ebc188b7281b012dae1c715d54c2ac` | `docs/four-service-integration.md`, `internal/infrastructure/securityclient`, `internal/infrastructure/coreclient`, `internal/infrastructure/peertls`, `deploy/config/booeluo.integrated.example.yaml` |
| Frontend | `sukanemoero/booeluo-frontend` | `6235122d1ce23f1cc286bcf5a72119ae132906d0c88ee7bf87b2625f9579594d` | `docs/peer-contracts.md`, `packages/auth/oidc.ts`, `scripts/bff/config.ts`, `deploy/quadlet/frontend.env.example` |

### Verified and active Keycloak realm clients (`booeluo`)

| Client ID | Type / Auth | Audience | Token profile | Allowed scopes / role |
| --- | --- | --- | --- | --- |
| `core-browser` | Public, PKCE S256 | `core-browser` (ID token) | Browser SSO (`typ=JWT`, no `client_id`) | `openid` only. Rejected by Core API, Backend API, and execution endpoints. |
| `core-api-client` | Confidential (`client-secret` via `client_secret_basic` or `client_secret_post` + PKCE S256) | `core-api` (exact single) | RFC 9068 `at+jwt`, RS256, `client_id=core-api-client`, `jti`, `sid`, `acr`, `<= 300s` | `core.registry.read`, `core.registry.use`, `core.execution.delegate`. Cannot mint execution grants directly. |
| `core-api` | Confidential (`client-secret`, no issuance flows) | Introspection caller for `aud=core-api` | RFC 7662 resource server only | Introspects live token/session state for `core-api` tokens; cannot mint tokens. |
| `core-backend-execution` | Confidential (`client-x509`, exact `CN=core-backend-execution` + exact SPIFFE URI SAN) | `core-execution` (exact single) | RFC 9068 `at+jwt`, RS256, `client_id=core-backend-execution`, `jti`, `act.sub`, `acr=aal2`, `<= 60s` | `core.registry.execute` via `urn:booeluo:params:oauth:grant-type:execution-delegation` only. No refresh tokens. |
| `backend-api` | Resource/audience client (bearer-only, no issuance flows) | `backend-api` (exact single) | Resource server audience target | Scopes `backend.jobs.read`, `backend.jobs.write`, `backend.jobs.admin`, `backend.admin`. Backend enforces `backend.jobs.admin`; `backend.admin` is kept for Frontend releases that still request it. Both are issued only to users with the `backend-admin` realm role. |
| `frontend-gateway` | Confidential (`client_secret_basic` + PKCE S256) | Separate single-audience tokens (`core-api` or `backend-api`) | RFC 9068 `at+jwt`, RS256, `client_id=frontend-gateway`, `jti`, `sid`, `acr`, `<= 300s` | Optional scopes for `core-api` (`core.library.*`, `core.favorites.write`, `core.registry.*`, `core.uploads.write`, `core.execution.delegate`) and `backend-api` (`backend.jobs.*`, `backend.admin`; admin scopes need the `backend-admin` role). Must request each audience in separate token calls. |

### Endpoints and token claim schemas

Base realm URL: `<issuer>` (default `https://localhost:18443/realms/booeluo`;
Distribution may expose a public HTTPS origin while local lifecycle probes use
`SECURITY_OIDC_DISCOVERY_URL` against the loopback listener with strict
`discovery.issuer == SECURITY_OIDC_ISSUER` verification):

- Discovery: `<issuer>/.well-known/openid-configuration` (advertises RFC 9207 `iss`, `S256` PKCE, `acr_values_supported: ["aal1", "aal2"]`)
- Authorization: `<issuer>/protocol/openid-connect/auth`
- Token: `<issuer>/protocol/openid-connect/token`
- JWKS: `<issuer>/protocol/openid-connect/certs` (RS256, 2048–4096-bit RSA keys)
- Revocation (RFC 7009): `<issuer>/protocol/openid-connect/revoke`
- Introspection (RFC 7662): `<issuer>/protocol/openid-connect/token/introspect`
- End session: `<issuer>/protocol/openid-connect/logout`

Required claim invariants verified across Security, Core, and Backend:

- **JOSE header (all API and execution tokens):** `alg=RS256`, `typ=at+jwt`
  (or `application/at+jwt`), non-empty `kid`, and none of `crit`, `jku`, `jwk`,
  `x5u`, `x5c`.
- **Core API access token:** exact `iss`, exact single `aud="core-api"`,
  `client_id="core-api-client"`, `sub`, `jti`, `sid`, `acr` (`aal1` or `aal2`),
  `iat`, `exp` (`exp - iat <= 300s`), and space-delimited `scope` subset of
  `openid core.registry.read core.registry.use core.execution.delegate`.
- **Execution grant:** exact `iss`, human `sub`, exact single
  `aud="core-execution"`, `client_id="core-backend-execution"`,
  `azp="core-backend-execution"`, `scope="core.registry.execute"`, unique UUID
  `jti`, `iat`, `nbf`, `exp` (`exp - iat <= min(60s, subject remaining TTL)`),
  positive integer `core_resource_id`, positive integer `core_revision_id`,
  string `core_job_id` (`^[a-zA-Z0-9_.:-]{1,128}$`),
  `act: {"sub": "spiffe://security.example.internal/workload/backend"}`, and
  `acr="aal2"`.
- **Back-channel logout token (RFC 8962):** `alg=RS256`, `iss`, `aud=<client_id>`,
  `sub`, `sid`, `events["http://schemas.openid.net/event/backchannel-logout"]`,
  and no `nonce`.

### Certificate identities and OpenBao workload contract

| Workload | Exact SPIFFE URI SAN | Subject CN / EKU | OpenBao auth role & KV v2 path |
| --- | --- | --- | --- |
| Backend execution & secret reader | `spiffe://security.example.internal/workload/backend` | `CN=core-backend-execution`, EKU `clientAuth` only | Role `backend-provider-reader` (`POST /v1/auth/cert/login`); read-only `GET /v1/kv/data/providers/<name>?version=<v>` (`secret_key: api_key`), mapped from Core opaque `credential_ref="security:<name>"`. |
| Core (non-provider metadata only) | `spiffe://security.example.internal/workload/core` | EKU `clientAuth` only | Never granted access to `kv/data/providers/*`. |
| Frontend (non-provider metadata only) | `spiffe://security.example.internal/workload/frontend` | EKU `clientAuth` only | Never granted access to `kv/data/providers/*`. |
| Security operator | `spiffe://security.example.internal/workload/operator` | EKU `clientAuth` only | Role `security-operator`; lifecycle read, Raft snapshot capture, and operator KV `create`/`update`/`delete`/`metadata` on configured workload paths. |

Backend's integrated configuration (`booeluo-backend@8603d00`) must set
`federation.openbao.kv_mount: kv`, `kv_prefix: providers`,
`cert_role: backend-provider-reader`, and `secret_key: api_key` to align with
Security's KV v2 mount (`kv`) and `SECURITY_VAULT_WORKLOADS` `secret_paths`.

### Coordinated peer contract proposals (pending freeze)

To preserve existing verified contracts and avoid uncoordinated realm mutations,
the following BFF and Backend audience additions are published as proposals for
cross-repository sign-off before modifying `deploy/keycloak/realm.json`:

1. **Dedicated Frontend BFF client (`frontend-gateway`):** Aligns
   `booeluo-frontend@6235122` Proposal 1 and `booeluo-core@f73a7716`
   `deploy/core/core.env.example` (`CORE_OIDC_API_CLIENTS=frontend-gateway`).
   Confidential client (`client_secret_basic` + S256 PKCE), exact redirect URI
   `<public-origin>/auth/callback`, post-logout `<public-origin>/posts`,
   RFC 9068 `at+jwt` (`aud="core-api"`, `client_id="frontend-gateway"`,
   `<= 300s`), rotating refresh tokens (`refreshTokenMaxReuse=0`), RFC 7009
   revocation, and RFC 8962 back-channel logout. Until frozen, Frontend can
   configure `BOOELUO_OIDC_CLIENT_ID=core-api-client` (which already supports
   `client_secret_basic`, verified live).
2. **Distinct Backend API audience (`backend-api`), scopes, and BFF token acquisition:**
   Aligns `booeluo-backend@8603d00` Proposals 1–2 and `booeluo-frontend@6235122`
   Proposal 2. Registers exact single audience `backend-api` (strictly distinct
   from `core-api` and `core-execution`), RFC 9068 `at+jwt` RS256 `<= 300s`,
   a dedicated `backend-api` RFC 7662 introspection resource server, and a
   non-RFC-8693 confidential acquisition flow (dedicated `backend-bff` client or
   narrow scoped grant; generic RFC 8693 `token-exchange` remains permanently
   disabled). **Coordination required before implementation:** Backend (`8603d00`)
   proposes `backend.jobs.read`, `backend.jobs.write`, `backend.jobs.admin`,
   while Frontend (`6235122`) also lists `backend.uploads.write`,
   `backend.search.read`, `backend.analysis.read`, `backend.graph.read`,
   `backend.admin.read`, `backend.admin.write`; both peers must freeze the final
   scope vocabulary and BFF acquisition flow before realm registration.
3. **Immutable `credential_version` in Core connection revisions (OpenAPI v1.2):**
   Aligns with `booeluo-backend@8603d00` Proposal 4 so Core's connection revision
   binds an explicit integer `credential_version >= 1` alongside
   `credential_ref="security:<name>"`, replacing Backend's temporary static
   `pinned_versions` map.
4. **Cross-service revocation freshness for queued jobs and Core sessions:**
   Coordinate RFC 8962 back-channel logout consumers and high-risk RFC 7662
   online introspection rules across Core and Backend; `booeluo-core@f73a7716`
   does not yet consume back-channel logout tokens.

## Core browser identity and API tokens

- Register only exact HTTPS callbacks ending in `/core/auth/callback` for
  `core-browser`. Core pins discovery-derived URLs and issuer, consumes flow
  state once in PostgreSQL, and validates `iss`, `aud`, `nonce`, RS256
  signature, and lifetime.
- Security never creates or activates Core accounts. Account linking remains an
  explicit Core operator workflow keyed on immutable `(iss, sub)`.
- `core-api-client` sets Keycloak's native `access.token.header.type.rfc9068=true`,
  maps `client_id` via an explicit protocol mapper, pins single audience `core-api`
  via `core-api-audience`, and omits `roles`/`account` scopes to prevent audience
  pollution.

## Execution delegation contract

Execution grants are issued by Keycloak's token endpoint via the narrowly scoped
`OAuth2GrantType` SPI (`urn:booeluo:params:oauth:grant-type:execution-delegation`):

1. **Independent workload verification:** The caller must authenticate as a
   confidential, enabled client with `booeluo.execution.delegation.enabled=true`
   (`core-backend-execution`). With `client-x509` and
   `booeluo.execution.required.mtls.san`, Keycloak verifies the TLS client
   certificate chain and the SPI verifies `clientAuth` EKU and an exact single
   matching SPIFFE URI SAN.
2. **Independent human delegation verification:** The caller submits a
   `subject_token` (`subject_token_type=urn:ietf:params:oauth:token-type:access_token`).
   The SPI validates the JOSE header (`RS256`, `at+jwt`/`application/at+jwt`, no
   `crit`/`jku`/`jwk`/`x5u`/`x5c`), verifies the signature against active/passive realm
   keys, enforces `iss`, exact `aud=core-api`, allowlisted `client_id` (`core-api-client` or `frontend-gateway`),
   scope `core.execution.delegate`, required step-up assurance
   (`booeluo.execution.required.acr=aal2` by default on `core-backend-execution`,
   denying password-only `aal1` tokens with `insufficient_user_authentication`),
   and checks **live** Keycloak state (`UserModel.isEnabled()`,
   `UserSessionModel.State.LOGGED_IN`, active client session, and realm/client/user
   `notBefore` cutoffs). Generic `client_credentials` and RFC 8693
   `token-exchange` grants remain disabled on `core-backend-execution`.
3. **Strict parameter allowlist:** Only standard client auth parameters plus
   `grant_type`, `subject_token`, `subject_token_type`, `core_resource_id`
   (positive 64-bit integer), `core_revision_id` (positive 64-bit integer), and
   `core_job_id` (`^[a-zA-Z0-9_.:-]{1,128}$`) are accepted. Any caller-supplied
   `sub`, `actor`, `requested_subject`, `aud`, `scope`, `exp`, `jti`, or extra
   parameter is rejected with HTTP 400.
4. **Signed grant output and audit:** Signed with the realm's active RS256 key
   (`typ=at+jwt`), binding `iss`, `sub`, `aud=core-execution`,
   `client_id=core-backend-execution`, `scope=core.registry.execute`, unique
   UUID `jti`, `core_resource_id` (integer), `core_revision_id` (integer),
   `core_job_id`, `act.sub` (verified workload identity), `acr`, and
   `exp - iat <= min(60s, subject_token remaining lifetime)`. Keycloak records a
   `TOKEN_EXCHANGE` audit event containing `core_resource_id`,
   `core_revision_id`, `core_job_id`, and `workload_identity` without logging
   raw token values.

### Uncertain redemption reconciliation contract

Core remains authoritative for resource ACLs, active revision verification,
account status, and atomic single-use redemption (`POST /core/v1/execution-snapshot`).
Backend owns durable job state, retries, and recovery:

- A `200 OK` returns the immutable snapshot (`snapshot_id` SHA-256) and opaque
  `credential_ref`. Backend must durably commit the snapshot before executing.
- A network timeout or crash during `POST /core/v1/execution-snapshot` leaves
  the redemption outcome **uncertain**: Core may have committed the redemption
  record even though Backend did not persist the response.
- A subsequent `409 execution_grant_consumed` on retry proves only that Core
  already recorded that `(iss, client_id, jti)` redemption; **it does not prove
  Backend received or stored the snapshot**.
- Before requesting a fresh execution grant (new `jti`) for the same `core_job_id`,
  Backend must check its durable job store:
  - If the snapshot is already persisted locally, proceed without redeeming again.
  - If no snapshot was persisted, record the ambiguous attempt in job audit state
    and mint a new short-lived grant (new `jti`) under the still-valid human
    delegation (or fail the job if the human delegation expired or was revoked).
  - Core's snapshot payload is deterministic for the exact active revision, so a
    replacement grant produces the same `snapshot_id` unless the revision changed
    (in which case Core returns `404` and Backend must fail or re-resolve).

## Identity assurance, revocation latency, and failure behavior

- **MFA, WebAuthn, and step-up:** Realm `booeluo` configures native TOTP
  (non-reusable codes), WebAuthn 2FA and passkey policies (user verification
  required), single-use recovery authentication codes, and an LoA-aware browser
  flow (`aal1` = password, `aal2` = second factor). Execution delegation enforces
  `booeluo.execution.required.acr=aal2` by default so high-risk execution grants
  remain gated behind verified `aal2` assurance; self-registration, password
  reset, implicit flow, direct access grants, and generic token exchange remain
  disabled.
- **Revocation latency (honest offline/online bounds):**
  - Core validates API and execution JWTs **offline** against cached JWKS (cache
    TTL up to 60s; bounded refresh after 5s retry delay on unknown `kid`).
  - Therefore, an already-issued API token remains valid at Core for up to its
    remaining `exp` (`<= 300s`), and an execution grant up to `<= 60s`, unless
    Core enforces local account suspension (`tokens_not_before`) or wires
    Keycloak's RFC 8962 back-channel logout / RFC 7662 introspection endpoints.
  - Security **does** enforce immediate online revocation for refresh tokens
    (RFC 7009), RFC 7662 introspection (`core-api`), RFC 8962 back-channel logout
    delivery, and execution grant issuance (live session and `notBefore` check).
- **Dependency failure behavior (fail-closed):**
  - If Keycloak is unreachable: new logins, token refreshes, online introspection,
    and execution grant issuance fail closed. Existing Core browser sessions and
    in-flight tokens with cached JWKS continue only until local expiry.
  - If OpenBao is unreachable or sealed: workload secret retrieval fails closed;
    Keycloak continues operating independently.

## Secrets and application PKI

Backend workloads authenticate directly to OpenBao with scoped certificate roles
(`allowed_uri_sans` + pinned issuer CA). Each role reads only its explicitly
configured, non-overlapping KV v2 `secret_paths` (for example
`kv/data/providers/<name>?version=N`, never wildcards or cross-workload paths).
The `security-operator` role is scoped to lifecycle administration, operator KV
version writes/soft-deletes on configured workload paths, and read-only Raft
snapshot capture (`sys/storage/raft/snapshot`) without requiring a root token.
Core, Frontend, and browser clients never receive AI provider secret bytes or
credentials inside Core snapshots.

Trust domains remain strictly separated: OIDC signing keys (Keycloak JWKS),
application PKI (step-ca / OpenBao PKI), OpenBao workload auth CA, platform mesh
identities (Distribution), and public ingress TLS (Distribution).
