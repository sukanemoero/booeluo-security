# Security contracts

## Components

| Candidate | Decision |
| --- | --- |
| [Keycloak](https://www.keycloak.org/server/containers) | Selected for the browser OIDC slice. One service plus PostgreSQL; real public-client S256, query-mode response issuer, RS256 ID token, refresh rotation and logout verified. Native WebAuthn, OTP, recovery and configurable authentication flows are available upstream; this realm does not enforce verified step-up or recovery. Apache-2.0. |
| [ZITADEL](https://zitadel.com/docs/apis/openidoauth/endpoints) | PostgreSQL-based candidate with PKCE, passkeys/MFA and token exchange. Exact Core-profile access tokens, job-context binding, unattended key storage and isolated runtime were not verified. Current upstream is AGPL-3.0; review redistribution and any commercial features before selection. |
| [Ory Hydra](https://www.ory.sh/docs/hydra/concepts/oauth2) | OAuth/OIDC and public PKCE, but Hydra needs login/consent and identity components for passkeys, MFA and recovery. More integration and independent storage decisions. Hydra is Apache-2.0; review other Ory components independently. No Core-profile or live runtime qualification. |
| [OpenBao](https://openbao.org/docs/) | Selected for KV v2, native certificate authentication, PKI, audit, TLS and encrypted integrated Raft storage in one process. MPL-2.0. PostgreSQL is used only by Keycloak and is under the PostgreSQL License. |

The pins in the deployment files are Linux/amd64 manifests: Keycloak 26.8.4,
OpenBao 2.7.4 and PostgreSQL 17.12 (see exact image in
[acceptance evidence](acceptance.md)). The optimized Keycloak image is built
from its pinned upstream image with no build network access. Update pins only
after upstream security and compatibility review. No custom HTTP API or signing
endpoint is exposed.

## Core browser identity

Core's contract was reviewed at `30ebf1a08dd28f022c548fcaef11040a777341b7`
and compared with the supplied baseline `409a49251693d7c036536324d1d93e32cc3ec78a`.
Register only the exact Core HTTPS callback ending in `/core/auth/callback`.
Core must pin discovery-derived URLs and issuer. Core holds flow state, consumes
it once before exchange and validates the returned `iss`, audience, nonce,
signature and lifetime before issuing its own business session.

Security does not create or activate Core accounts. Use Core's documented
operator workflow: stage the immutable issuer/subject and evidence, link or
provision only after approval, and inspect the durable pending/failed/active
state before retrying. Record evidence and native ID; never link by email,
username, password hash or any reusable legacy credential. Authentication
suspension and Core business suspension are distinct. Core currently validates
JWTs offline with up to 60 seconds of JWKS cache; accepted tokens remain usable
within their expiry and local Core policy. Do not promise immediate external
revocation: Core needs authenticated back-channel logout and a fail-closed
online revocation/step-up check for sensitive operations.

## API and execution delegation

The verified browser Keycloak access token has JOSE `typ=JWT` and no
`client_id` claim in this configuration. Core requires RS256, `at+jwt` or
`application/at+jwt`, an exact single audience, a distinct allowlisted client,
`scope`, `jti`, and bounded lifetime. Browser ID tokens are not API tokens.
Keep Core API and execution configuration disabled until a supported provider
profile or reviewed extension has passed the real Core tests.

[Standard Keycloak token exchange](https://www.keycloak.org/securing-apps/token-exchange)
is not evidence of authorized per-job claim binding. A future implementation
must authenticate the Backend workload separately, validate the active human
delegation, and sign only the intended execution audience, client, actor,
`core.registry.execute`, unique `jti`, exact positive integer resource and
active revision IDs, bounded job ID and at most 60 seconds of validity. Never
take an actor or arbitrary signed claims from the caller. Core remains the
final resource/ACL and replay authority. Backend owns durable job state and
retry: reconcile an uncertain redemption response before requesting a fresh
grant; do not interpret a replay denial as proof that Backend received the
snapshot. Core/Backend need a reviewed reconciliation contract for that case.

## Secrets and application PKI

Backend workloads authenticate directly to OpenBao with scoped certificate
roles. A reference maps to an exact policy-approved KV v2 path and pinned
version; permission to use a registry resource does not grant access to secret
bytes. Core, Frontend and browser clients must not receive provider credentials.
Do not put credentials in Core snapshots. Rotation is a versioned operator
operation unless the external provider supports revocation and reissue.

For application certificates, generate private keys locally and submit a CSR.
Bind signing roles to explicit names and short TTLs. Distribute and verify the
trust bundle, overlap issuers during rotation, and confirm a fresh handshake
before removing old trust. Revocation requires current CRL/OCSP enforcement
by peers, not merely a successful revoke API call. Public edge TLS and workload
mesh certificates are Distribution responsibilities. OIDC signing belongs to
the IdP. Do not share keys or relax peer verification on failure.
