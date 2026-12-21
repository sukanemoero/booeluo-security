# Acceptance evidence

The local qualification used Rootless Podman 6.2.1, Netavark, cgroup v2 and
seccomp on Linux/amd64. SELinux and AppArmor were inactive on this host.
The Security base was `81fabd03042ca7649680020114aa7b388c1c975f`.
The existing Core preview was left running on localhost:8080. Tests used unique
fixture names, internal bridges, generated TLS material and tmpfs data.

| Image | Digest / local image ID |
| --- | --- |
| Keycloak 26.8.4 base | `sha256:7cc5baee489034dfc342026693464fb19fb184b40322e312fd4f63673452a276` |
| Optimized Keycloak image | `sha256:ea39ed39b9e7dffb8299d6920b3f81735ccfde0dd8fef43f699185e8746fa889` |
| OpenBao 2.7.4 | `sha256:e4041d79e8d97bb94101afcaf3aee114717f4173ca2c68576ef6c815aaa5475f` |
| PostgreSQL 17.12 | `sha256:c971265bf9c7e0a53d124a8d1d08ec8ced4d51476eba8ae119301a925f8b83f5` |
| Core disposable image | `sha256:57d7772125313b3284e32279ac843c3cf2606a8b05914e5aba552e5f00129494` |

## Rootless Security suite

Run the [README quickstart](../README.md#run-the-disposable-acceptance-tests).
The combined executable run produced **33 passing checks**. It uses real
upstream services, browser-flow HTTP requests, and local OpenSSL verification.
It does not run a graphical browser or a hardware authenticator.

| Gate | Status | Evidence and limits |
| --- | --- | --- |
| Identity | Partial | HTTPS discovery/JWKS, real public-client login and S256, wrong redirect/missing or wrong verifier rejected, code one-time exchange, ID token signature/issuer/audience/nonce/lifetime, refresh rotation/reuse denial, logout. ID token wrong nonce and issuer were also exercised in the fixture verifier. WebAuthn, recovery, step-up, expired/unknown-key/tampered-token tests and JWKS rotation are open. |
| Secrets | Partial | Production-mode OpenBao initialized and resealed on restart. Verified versioned KV, pinned cert roles, denied cross-resource read/write/list, token renewal/revocation, root revocation, secret-free process arguments/environment/logs and HMAC audit output. Encrypted backup/restore remains unqualified. |
| Lifecycle | Partial | The real bootstrap and CLI unseal ran against disposable OpenBao with GnuPG 2.4.9. Verified serialized concurrent initialization, repeated startup, 0600 encrypted shares, durable cluster ID, restart/unseal, status failure exit, no reinitialization over missing storage, and fail-closed missing/tampered/unsafe/interrupted state. Make target dispatch and Quadlet generation were checked; the fixtures did not install or start units in the host user manager. |
| Application PKI | Partial | CSR-only issue, short-lived signed client certificate, denied wrong name/role and untrusted peer, expiry and fresh mTLS handshake, revoke and CRL-verified rejection. CA rotation overlap, renewed fresh handshake with two issuers, and deployment-side CRL/OCSP enforcement remain open. |
| Runtime | Partial | Rootless build/start, checked non-root UID, zero effective caps, NNP, seccomp, read-only roots, memory/PID/CPU limits, loopback-only bindings, no socket binds, private DB network without IPv4 default route. Stopping either service left the other process running. Cross-user networking, target-host LSM, failure recovery beyond the fixture cases and production sizing remain open. |
| Release | Partial | Generated units passed `systemd-analyze --user --generators=true verify` using only temporary artifacts. Syft 1.57.2 generated SPDX inventories from Podman OCI archives (OpenBao 322 packages, optimized Keycloak 562, PostgreSQL 160). Full vulnerability scans, signed release provenance, backup/restore and rollback gates remain open. |

A single `podman stats --no-stream` sample after test requests showed memory
usage of 59.2 MB (OpenBao), 106 MB (PostgreSQL), and 568.2 MB (Keycloak),
with 7, 9 and 41 PIDs respectively. This is a synthetic smoke-test sample.

## Core

The live browser integration suite produced **4 passing checks**: wrong
callback issuer/state and same-name auto-link denial; successful real SSO to
explicitly linked native user ID 1701; Core rejection of both browser token
kinds with execution disabled; Core business suspension revoking the existing
session and denying new login. It used an independent Core database and local
mTLS connections. Core was not modified.

To rerun, use a clean disposable Core checkout pinned to
`30ebf1a08dd28f022c548fcaef11040a777341b7`. The Core checkout must be separate
from any preview. Pull the Ruby and Node digests declared in that revision's
workflow, then use its Containerfile to build the exact revision:

```sh
CORE_SHA=30ebf1a08dd28f022c548fcaef11040a777341b7
RUBY_IMAGE=docker.io/library/ruby@sha256:f27392919e908fcde59839b4d2f126e520a27a27318266d58c332d4e6c59bdef
NODE_IMAGE=docker.io/library/node@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
podman pull "$RUBY_IMAGE"
podman pull "$NODE_IMAGE"
podman build --pull=never --security-opt=no-new-privileges \
  --build-arg "RUBY_IMAGE=$RUBY_IMAGE" --build-arg "NODE_IMAGE=$NODE_IMAGE" \
  --label "org.opencontainers.image.revision=$CORE_SHA" \
  --iidfile /tmp/opencode/security-core.iid -f "$CORE_SOURCE/Containerfile" "$CORE_SOURCE"
python3 -B tests/core_acceptance.py --tmpdir /tmp/opencode --core-source "$CORE_SOURCE" \
  --core-image "$(cat /tmp/opencode/security-core.iid)" \
  --keycloak-image "$(cat /tmp/opencode/security-keycloak.iid)"
```

**Blocked:** Core API issuance and execution grant redemption. The tested
Keycloak browser access token has `typ=JWT` and lacks `client_id`; Core expects
the RFC 9068 profile. No approved workload exchange binds a verified actor to
the exact job and revision claims. Consequently real grant expiry/replay,
resource-denial and concurrent redemption remain unverified across services.
See [contracts](contracts.md#api-and-execution-delegation) for the required
contract and reconciliation behavior.
