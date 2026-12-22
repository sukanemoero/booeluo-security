# Security contracts

## Components

| Component | Decision and license |
| --- | --- |
| [Keycloak 26.8.4](https://www.keycloak.org/server/containers) | Selected IdP and token authority. Provides public-client S256 PKCE browser SSO, native RFC 9068 `at+jwt` API tokens, native TOTP/WebAuthn/passkey/recovery policies, LoA/ACR step-up (`aal1`/`aal2`), refresh rotation, RS256 JWKS rotation, RFC 7009 revocation, RFC 7662 introspection, RFC 8962 back-channel logout, and `client-x509` workload auth. Extended with one narrowly scoped `OAuth2GrantType` SPI (`booeluo-execution-delegation.jar`) for job-bound execution grants. Apache-2.0. |
| [OpenBao 2.7.4](https://openbao.org/docs/) | Selected secrets and application PKI authority. Provides KV v2, native certificate auth, PKI, HMAC audit, TLS-only listener, and encrypted integrated Raft storage. MPL-2.0. |
| [PostgreSQL 17.12](https://www.postgresql.org/) | Dedicated identity database for Keycloak over mTLS (`verify-full`, cert auth only). PostgreSQL License. |
| [step-ca 0.31.0](https://smallstep.com/docs/step-ca/configuration/) | Optional standalone application CA for workload and service certificates. Apache-2.0. |

All runtime and build-stage images are pinned by immutable Linux/amd64 SHA-256
digest (see [acceptance evidence](docs/acceptance.md)). The Keycloak build stage
uses a pinned Eclipse Temurin JDK 21 image (`--network=none`) solely to compile
and unit-test the SPI against Keycloak's own JARs; no build tools ship in the
runtime image.

## Client and token separation

Core's integration contract was reviewed and verified live against
`f73a7716c9021d024eee17ece14d021d39dcf2ab` without modifying Core.

| Client ID | Type / Auth | Audience | Token profile | Allowed scopes / role |
| --- | --- | --- | --- | --- |
| `core-browser` | Public, PKCE S256 | `core-browser` (ID token) | Browser SSO (`typ=JWT`, no `client_id`) | `openid` only. Rejected by Core API and execution endpoints. |
| `core-api-client` | Confidential (`client-secret` / PKCE S256) | `core-api` (exact single) | RFC 9068 `at+jwt`, RS256, `client_id=core-api-client`, `jti`, `<= 300s` | `core.registry.read`, `core.registry.use`, `core.execution.delegate`. Cannot mint execution grants directly. |
| `core-api` | Confidential (`client-secret`, no issuance flows) | Introspection caller for `aud=core-api` | RFC 7662 resource server only | Introspects live token/session state for `core-api` tokens; cannot mint tokens. |
| `core-backend-execution` | Confidential (`client-x509` + exact SPIFFE URI SAN) | `core-execution` (exact single) | RFC 9068 `at+jwt`, RS256, `client_id=core-backend-execution`, `jti`, `<= 60s` | `core.registry.execute` via `urn:booeluo:params:oauth:grant-type:execution-delegation` only. No refresh tokens. |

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
   `crit`/`jku`/`jwk`/`x5u`), verifies the signature against active/passive realm
   keys, enforces `iss`, exact `aud=core-api`, allowlisted `client_id=core-api-client`,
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
(`allowed_uri_sans` + pinned issuer CA). Each role reads only its authorized KV
v2 path and pinned credential version (`?version=N`). The `security-operator`
role is scoped to lifecycle administration and read-only Raft snapshot capture
(`sys/storage/raft/snapshot`) without requiring a root token. Core, Frontend,
and browser clients never receive AI provider secret bytes or credentials inside
Core snapshots.

Trust domains remain strictly separated: OIDC signing keys (Keycloak JWKS),
application PKI (step-ca / OpenBao PKI), OpenBao workload auth CA, platform mesh
identities (Distribution), and public ingress TLS (Distribution).
