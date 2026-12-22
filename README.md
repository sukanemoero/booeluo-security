# Booeluo Security

Identity, secrets, and application PKI for Booeluo. Security owns authentication,
execution grant delegation, and secret lifecycle. Core owns native accounts,
resource authorization, and atomic grant redemption; Backend owns durable jobs;
Distribution owns public ingress and mesh.

This repository provides Keycloak 26.8.4 (with a narrowly scoped execution
delegation grant SPI) and OpenBao 2.7.4 as independent Rootless Podman services,
with a dedicated PostgreSQL 17.12 instance for Keycloak and optional standalone
step-ca 0.31.0 PKI. Browser SSO, RFC 9068 API tokens, mTLS-authenticated
execution delegation, RS256 signing-key rotation, and scoped OpenBao provider
secret resolution are verified against pinned disposable Core (`f73a7716`) and
real pinned Backend (`8603d00`) peer clients.

## Lifecycle interface

All targets run under local Rootless Podman and a systemd user manager:

| Target | Purpose |
| --- | --- |
| `make build` | Build the optimized Keycloak (with SPI) and unprivileged step-ca images offline. |
| `make up` | Start installed Security units, initialize fresh OpenBao storage, and unseal. |
| `make down` | Stop Security units without deleting persistent state or unseal records. |
| `make restart` | Restart units and restore OpenBao and Keycloak readiness. |
| `make status` | Report separated liveness, capability readiness, transport mode, and aggregate state (`securityctl.py status --json` for JSON). |
| `make logs` | Show systemd user journal logs for the configured Security instance. |
| `make test` | Run disposable Security and PKI suites (plus pinned Core and Backend peer suites when configured). |
| `make unseal` | Unseal OpenBao using existing encrypted Shamir shares (never initializes). |
| `make export-trust` | Export public CA bundle and peer endpoints (never exports private keys). |

## Quickstart

For standalone Rootless Podman installation (persistent or external PostgreSQL,
local TLS certificates, OpenBao unseal, and peer connection), see
[docs/install.md](docs/install.md).

To build and run the disposable acceptance tests:

On Linux as an unprivileged user, install Podman, Python 3.10+, OpenSSL, GnuPG,
`keytool`, and `util-linux`. Pull the reviewed base digests once, build locally
offline, and run the disposable tests against an existing tmpfs directory:

```sh
podman pull quay.io/keycloak/keycloak@sha256:7cc5baee489034dfc342026693464fb19fb184b40322e312fd4f63673452a276
podman pull docker.io/library/eclipse-temurin@sha256:2537ea1d5dea808ac260397dccf99d1c98b386677bb316a7c8554c504d232645
podman pull docker.io/openbao/openbao@sha256:e4041d79e8d97bb94101afcaf3aee114717f4173ca2c68576ef6c815aaa5475f
podman pull docker.io/library/postgres@sha256:c971265bf9c7e0a53d124a8d1d08ec8ced4d51476eba8ae119301a925f8b83f5
podman pull "$(cat deploy/pki/step-ca.image)"
make build
SECURITY_TMPDIR=/tmp make test
```

Fixture listeners bind dynamically allocated loopback ports on isolated internal
networks with fresh TLS material and separate state. Run individual gates with
`tests/acceptance.py --only vault|identity|lifecycle`. See
[acceptance evidence](docs/acceptance.md#peer-interoperability) for running the
pinned Core (`SECURITY_CORE_SOURCE`, `SECURITY_CORE_IMAGE`) and Backend
(`SECURITY_BACKEND_SOURCE`) peer interoperability suites.

- [Component choices and integration contracts](docs/contracts.md)
- [Lifecycle setup, Quadlet installation, and recovery](docs/operations.md)
- [Certificate providers and workload authentication](docs/pki.md)
- [First login: Keycloak and OpenBao](docs/first-login.md)
- [Acceptance evidence and remaining gates](docs/acceptance.md)
- [Caddy certificate options](docs/caddy-tls.md)

This checkout did not ship a project-wide license. The upstream components retain
their own [licenses](docs/contracts.md#components).
