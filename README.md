# Booeluo Security

Identity, secrets, and application PKI for Booeluo. Security owns authentication
and secret lifecycle. Core owns native accounts, resource authorization, and
grant redemption; Backend owns jobs. Distribution owns public ingress and mesh.

This repository provides Keycloak and OpenBao as independent Rootless Podman
services, with a dedicated PostgreSQL instance for Keycloak. It includes a public
OIDC client with S256 PKCE, a TLS-only OpenBao Raft server, certificate-based
operator bootstrap, and scripted Shamir unseal. The deployment templates are
for local qualification. Browser login has been verified against a pinned
disposable Core build. API access tokens and execution grants remain disabled.

## Run the disposable acceptance tests

On Linux as an unprivileged user, install Podman, Python 3.10+, OpenSSL, GnuPG
and util-linux. Store fixture material under an existing writable tmpfs directory.

```sh
podman pull "$(sed -n 's/^Image=//p' deploy/quadlet/security-openbao.container.in)"
podman pull "$(sed -n 's/^Image=//p' deploy/quadlet/security-db.container.in)"
podman build --network=none --pull=missing --cap-drop=ALL \
  --security-opt=no-new-privileges --iidfile /tmp/opencode/security-keycloak.iid \
  -f deploy/keycloak/Containerfile deploy/keycloak
python3 -B tests/acceptance.py --tmpdir /tmp/opencode \
  --keycloak-image "$(cat /tmp/opencode/security-keycloak.iid)"
```

Use a different scratch location if `/tmp/opencode` is unavailable; the test
checks that it is on tmpfs. Use local Podman with no remote engine environment.
Fixture listeners are on dynamically allocated loopback ports. The tests use
fresh TLS identities, private bridges, and separate state. The test can also
run individual gates with `--only vault`, `--only identity`, or
`--only lifecycle`. See the [Core test instructions](docs/acceptance.md#core)
for the additional interoperability checks.

- [Certificate providers and workload login](docs/pki.md)
- [First login: Keycloak and OpenBao](docs/first-login.md)
- [Lifecycle setup and recovery](docs/operations.md)
- [Component choices and integration contracts](docs/contracts.md)
- [Acceptance evidence and remaining gates](docs/acceptance.md)
- [Caddy certificate options](docs/caddy-tls.md)

This checkout did not ship a project-wide license. The upstream components retain
their own [licenses](docs/contracts.md#components).
