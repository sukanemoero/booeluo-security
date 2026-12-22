# Certificate providers

Use **standalone** when Security issues its own application certificates via
step-ca. Use **external-file** when certificates are supplied by an external PKI.
Use **external-spiffe** only with a qualified SPIRE Agent and workload
attestation. Providers never silently fall back to another mode.

```mermaid
flowchart LR
    Step["Standalone: step-ca"]
    Files["External: certificate files"]
    Agent["External: SPIFFE Agent"]
    Step --> Pair["Private directory per workload"]
    Files --> Pair
    Agent --> Helper["SPIFFE Helper"] --> Pair
    Pair --> Validate["Validate, then activate"]
    Validate --> App["Workload or OpenBao listener"]
    App -->|"Direct mTLS + exact URI role"| Vault["OpenBao"]
    App -->|"Direct mTLS (client-x509 + URI SAN)"| KC["Keycloak execution delegation"]
    Vault -->|"Short-lived token"| KV["One allowed KV path"]
```

Trust policies stay strictly separated across OIDC signing (Keycloak JWKS),
application PKI, OpenBao workload auth, platform mesh identities (Distribution),
and public ingress certificates (Distribution). Never replace a client
certificate with a forwarded HTTP header.

## Standalone: first start

Set `CA_STATE` outside Git, `CA_PASSWORDS` on an owner-only tmpfs directory
containing three distinct `0600` password files (`password`, `client`, `server`,
each >= 20 characters), and separate `0700` tmpfs directories for workloads and
OpenBao.

```sh
podman pull "$(cat deploy/pki/step-ca.image)"
make build
CA_ID=$(podman image inspect --format '{{.Id}}' localhost/booeluo/security-step-ca:local)
python3 -B scripts/pki.py init --state "$CA_STATE" --passwords "$CA_PASSWORDS"
python3 -B scripts/render-quadlets.py --pki-mode standalone --ca-only \
  --ca-state "$CA_STATE/ca" --ca-image "$CA_ID" \
  --ca-password-dir "$CA_PASSWORDS" --output "$CA_QUADLETS"
```

Install the rendered CA units using
[Quadlet installation](operations.md#prepare-and-install-quadlets) and start
`<instance>-step-ca.service`. The encrypted offline root key lives in
`CA_STATE/ca/offline` and is never mounted into the running CA container.

### Enroll workloads and OpenBao

```sh
python3 -B scripts/pki.py issue --state "$CA_STATE/ca" \
  --destination "$WORK_RUNTIME" --kind client \
  --identity spiffe://security.example.internal/workload/backend \
  --password "$CA_PASSWORDS/client"
python3 -B scripts/pki.py issue --state "$CA_STATE/ca" \
  --destination "$VAULT_RUNTIME" --kind server --identity 127.0.0.1 \
  --password "$CA_PASSWORDS/server"
```

Repeat the client issuance in a separate directory for the OpenBao operator.
For managed OpenBao TLS, place `deploy/openbao/bao-pki.hcl` and
`transport-ca.crt` in `VAULT_RUNTIME`, render Security units with
`--pki-mode standalone`, and install them.

### Give workloads access to OpenBao

Copy [workloads.json.example](../deploy/pki/workloads.json.example) to a
protected file and set `SECURITY_VAULT_WORKLOADS`. Each role pins an exact
SPIFFE URI SAN and CA bundle (1 to 8 unexpired `CA:TRUE` certificates, supporting
CA rotation overlap bundles). OpenBao grants each role read-only access to its
own `kv/data/<name>` path only; Core and Frontend roles must never be granted
access to AI provider secret paths.

## External file

Stage `ca.crt`, `server.crt`, and `server.key` (or `client.crt` and `client.key`)
on tmpfs and activate:

```sh
python3 -B scripts/pki.py activate --source "$SOURCE" \
  --destination "$VAULT_RUNTIME" --kind server --identity 127.0.0.1
```

Render with `--pki-mode external-file` (omitting all local-CA flags; passing CA
flags in external modes is rejected). To activate a rotated OpenBao server leaf
from a trusted CA without restarting OpenBao:

```sh
python3 -B scripts/pki.py reload-openbao --destination "$VAULT_RUNTIME" \
  --identity 127.0.0.1 --container "systemd-${SECURITY_INSTANCE:-security}-openbao"
```

### CA rotation trust overlap

To rotate an issuing CA without downtime:

1. Concatenate old and new root CA certificates into a combined trust bundle
   (`ca-overlap.crt`). Both `scripts/pki.py` and `scripts/securityctl.py`
   validate multi-CA bundles (rejecting expired certs, non-CA certs, and private
   keys).
2. Stage `ca-overlap.crt` into `transport-ca.crt` and workload role trust, then
   restart and unseal OpenBao. Fresh mTLS handshakes succeed for certificates
   from both old and new issuers during the overlap window.
3. Reissue server and workload leaves under the new CA and verify fresh
   handshakes.
4. Remove the old CA from `transport-ca.crt` and role trust, restart and unseal
   OpenBao, and verify old-CA leaves are rejected.

## External SPIFFE

Use `--pki-mode external-spiffe --spiffe-socket "$SPIRE_SOCKET" --spiffe-output "$WORK_RUNTIME"`.
Validate written files with `pki.py validate --spiffe --kind client` before use.
Live SPIRE Agent/Server attestation and SVID renewal remain **unqualified**
(blocked until a real rootless SPIRE Agent environment is provisioned); do not
treat synthetic URI SAN tests as SPIRE interoperability.

## Renewal and troubleshooting

- **Standalone rotation:** Configure [rotation.json.example](../deploy/pki/rotation.json.example)
  (set `openbao_container` when using a custom `SECURITY_INSTANCE`), render with
  `--ca-rotation-config`, and enable `<instance>-ca-rotation.timer`.
- **CA outage / bad input:** Existing generations stay active if renewal or
  validation fails; fix the fault before certificate expiry.
- **Wrong role or CA:** Verify leaf URI SAN, EKU (`clientAuth`/`serverAuth`),
  and trust bundles. Never disable TLS verification.

## Selection

| Project | License | Role |
| --- | --- | --- |
| step-ca / step CLI 0.31.0 | Apache-2.0 | Pinned standalone CA (`deploy/pki/step-ca.image`), local unprivileged build. |
| OpenBao 2.7.4 | MPL-2.0 | Secrets, KV v2, certificate auth, internal PKI. |
| SPIFFE Helper | Apache-2.0 | Optional external-spiffe file adapter (`deploy/pki/spiffe-helper.image`; image reports `0.11.0-dev-unk`, unqualified). |
| Caddy / Kuma | Apache-2.0 | Owned by Distribution, not Security. See [Caddy options](caddy-tls.md). |
