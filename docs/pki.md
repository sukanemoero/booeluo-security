# Certificate providers

Use **standalone** when Security has to issue its own certificates. Use
**external-file** when another team already provides certificates. Use
**external-spiffe** only with an approved SPIRE Agent and workload attestation.

```mermaid
flowchart LR
    Step["Standalone: step-ca"]
    Files["External: certificate files"]
    Agent["External: SPIRE Agent"]
    Step --> Pair["Private directory per workload"]
    Files --> Pair
    Agent --> Helper["SPIFFE Helper"] --> Pair
    Pair --> Validate["Validate, then activate"]
    Validate --> App["Workload or OpenBao listener"]
    App -->|"Direct mTLS + exact URI role"| Vault["OpenBao"]
    Vault -->|"Short-lived token"| KV["One allowed KV path"]
```

The CA used for OpenBao login must work before OpenBao is initialized. Security
does not run Kuma, Caddy or a SPIRE Server. A Caddy public certificate, a Kuma
mesh identity and an OpenBao login identity have separate trust policies.
Never replace a client certificate with a forwarded HTTP header. If a future
gateway carries certificate-auth traffic, keep the TLS session intact through
to OpenBao.

## Standalone: first start

Use Rootless Podman. Set `CA_STATE` to a protected directory outside Git,
`CA_PASSWORDS` to an owner-only directory on tmpfs, and `WORK_RUNTIME` and
`VAULT_RUNTIME` to separate owner-only tmpfs directories. Create three
different password files in `CA_PASSWORDS`, each mode `0600`:

| File | Who uses it |
| --- | --- |
| `password` | step-ca uses it to open the encrypted intermediate key. |
| `client` | The enrollment operator uses it to issue a new client identity. |
| `server` | The enrollment operator uses it to issue or rotate server identities. |

Supply the passwords from your approved key source. Never mount the
enrollment passwords, CA signing keys, or another workload's private key
into a workload container.

```sh
podman pull "$(cat deploy/pki/step-ca.image)"
podman build --network=none --pull=never --cap-drop=ALL \
  --security-opt=no-new-privileges --iidfile "$CA_IID_FILE" \
  -f deploy/pki/Containerfile deploy/pki
python3 -B scripts/pki.py init --state "$CA_STATE" --passwords "$CA_PASSWORDS"
python3 -B scripts/render-quadlets.py --pki-mode standalone --ca-only \
  --ca-state "$CA_STATE/ca" --ca-image "$(cat "$CA_IID_FILE")" \
  --ca-password-dir "$CA_PASSWORDS" --output "$CA_QUADLETS"
```

`CA_QUADLETS` must exist and be empty. Install the two rendered CA units
using the [local Quadlet procedure](operations.md#prepare-quadlets), then
`systemctl --user start security-step-ca.service`. The CA has its own
internal network. Only authorized host tooling needs the loopback listener.

The initialized CA directory is reused. The encrypted offline root key
is in `CA_STATE/ca/offline`; back it up separately. Only the encrypted
intermediate key, public certificates, configuration and CA database are
mounted into the CA. If initialization stops halfway, inspect the staged
state. Do not delete it and silently generate another root.

### Enroll a workload and the vault

```sh
python3 -B scripts/pki.py issue --state "$CA_STATE/ca" \
  --destination "$WORK_RUNTIME" --kind client \
  --identity spiffe://security.example.internal/workload/backend \
  --password "$CA_PASSWORDS/client"
python3 -B scripts/pki.py issue --state "$CA_STATE/ca" \
  --destination "$VAULT_RUNTIME" --kind server --identity 127.0.0.1 \
  --password "$CA_PASSWORDS/server"
```

An enrollment operator selects the exact identity. The CA checks the
provisioner credential, and each private key is generated separately.
A workload receives only its own files. A client can rekey with its current
certificate and cannot change its identity during rekey. Repeat the client
command in a **separate directory** for the OpenBao operator. The default
client lifetime is one hour; the default server lifetime is 12 hours.
Set `--client-ttl`, `--server-ttl`, and `--max-ttl` on a fresh init to
change them. The root and intermediate use the upstream init defaults.

For either managed server mode:

1. Copy `deploy/openbao/bao-pki.hcl` into `VAULT_RUNTIME` as
   `bao-pki.hcl` with mode `0600`. Put the CA bundle used to verify
   incoming OpenBao clients at `VAULT_RUNTIME/transport-ca.crt`.
2. Render the [Security units](operations.md#prepare-quadlets) with
   `--pki-mode standalone` and the same `--ca-state`, `--ca-image`,
   and `--ca-password-dir`, this time without `--ca-only`. The renderer
   checks the OpenBao server leaf and key before generating the unit.
3. Point the [lifecycle variables](operations.md#lifecycle-configuration)
   at the server trust bundle and your operator's PEM files. Use the resolved
   operator generation paths, for example
   `$(readlink -f "$OPERATOR_RUNTIME/current/client.crt")`.
   Keep the operator identity separate from workload rotation.

### Give the workload access to OpenBao

Before first OpenBao startup, copy
[workloads.json.example](../deploy/pki/workloads.json.example) to a
protected file and set `SECURITY_VAULT_WORKLOADS` to its path. For each
workload, use its exact URI SAN and the CA bundle allowed to sign it. The
OpenBao TLS listener also has to trust that issuer. Run `make up` as
described in [operations](operations.md).

OpenBao maps a certificate to its configured role only if the CA **and**
URI SAN match. Use an issuer that attests the workload and issues exactly one
URI SAN per client identity. Role `backend` can read only `kv/data/backend`. The
operator can write that path without reading its contents. The workload
logs in through `POST /v1/auth/cert/login` with its own mTLS certificate
and `{"name":"backend"}`. See the [operator login example](first-login.md#openbao-sign-in-with-your-operator-certificate)
for the HTTPS request format. Replace the role and certificate paths for a
workload; do not give it the operator's certificate.

Tokens default to a 15-minute TTL and a 30-minute hard maximum. Renew or
revoke the token through its self-service API, or log in again with a valid
certificate. Expiring a certificate does not revoke tokens already issued.
The initial root token is still revoked. A changed role or CA list on an
existing vault requires operator reconciliation; `make up` will not silently
change the authorization policy.

## External file

Point `SOURCE` at a protected tmpfs directory containing `ca.crt`,
`server.crt`, and `server.key` (use `client.crt` and `client.key`
for a client). Include any intermediates after the leaf in the leaf PEM file.

```sh
python3 -B scripts/pki.py activate --source "$SOURCE" \
  --destination "$VAULT_RUNTIME" --kind server --identity 127.0.0.1
```

The source is read-only to this command. It checks expiry, chain, key,
TLS usage and the exact SAN, then switches `current/` to the validated
pair. Follow the managed server setup above, but render
`--pki-mode external-file` and omit every local-CA option. This does not
start step-ca or fall back to it.

For a replacement leaf from the same trusted CA, repeat `activate`, then:

```sh
python3 -B scripts/pki.py reload-openbao --destination "$VAULT_RUNTIME" --identity 127.0.0.1
```

Check a fresh mTLS connection. To change incoming client trust, stage the
old and new CA bundles together, review the matching roles, and schedule a
restart and unseal. Reloading a leaf does not reload the TLS listener's
client trust. Keep old trust only as long as the migration requires.

## External SPIFFE

Use the external-file process for the OpenBao server leaf. Add
`--pki-mode external-spiffe --spiffe-socket "$SPIRE_SOCKET"
--spiffe-output "$WORK_RUNTIME"` when rendering. The optional helper writes
`ca.crt`, `client.crt`, and `client.key` to that workload's tmpfs
directory. Install the rendered unit and start `security-spiffe.service` under
the deployment user. Before using a new set, run `pki.py validate --spiffe --kind client`
with the expected URI. Consumers must reopen the files and retry validation
if an update is in flight. Do not accept an invalid or expired pair.

The Agent socket must be accessible to the mapped deployment user inside
an owner-only directory. Mount the dedicated socket directory without
changing the Agent's SELinux label. The controller must supply workload
attestation, an approved trust domain and the socket access policy. Socket
access or a container name alone does not prove the workload's identity.
Use external-file where rootless socket access or attestation cannot be
qualified. Live Agent/SVID interoperability is not yet qualified here.

## Renewal and troubleshooting

- **Standalone:** Copy [the renewal example](../deploy/pki/rotation.json.example)
  to a protected config file. Render with `--ca-rotation-config`, install and
  start `security-ca-rotation.timer`. The timer checks every five minutes.
  Client rekey proves possession of the old identity; automatic server
  reissue uses the protected server provisioner password to create a new key.
  The vault can receive a reload signal after publication. Check
  `journalctl --user -u security-ca-rotation.service` after a failed check.
- **Bad input or CA unavailable:** The previous generation stays active if
  validation or issuance fails. Fix the cause before expiry. After an expired
  client certificate, return to operator enrollment. Remove superseded
  generation directories from tmpfs after all consumers have reopened the
  current files and no operational rollback needs them.
- **Wrong role:** Compare the leaf URI, the deployed role and both CA
  bundles. Do not widen a role or disable TLS verification to make it work.
- **Switch provider:** Stage the new trust, issue and validate each new
  workload identity, start with a separate fixture, then switch endpoints
  and retire old credentials. Preserve the OpenBao Raft state and encrypted
  unseal records. A trust migration is not a new vault initialization.

## Selection

| Project | License | Decision |
| --- | --- | --- |
| step-ca and step CLI | Apache-2.0 | Pinned 0.31.0 image for the independent CA and packaged CLI. Local build drops the need for its low-port file capability. |
| OpenBao | MPL-2.0 | Existing pinned 2.7.4; TLS and native certificate auth verified. Not the bootstrap CA. |
| SPIRE and SPIFFE Helper | Apache-2.0 | Agent and Server stay external. The digest from the Helper 0.12.4 tag provides the optional file interface; see the [version discrepancy](acceptance.md#certificate-providers). |
| Caddy and Kuma | Apache-2.0 | Remain controller concerns. See [Caddy leaf options](caddy-tls.md). Neither is an OpenBao login authority here. |

References: [Smallstep configuration](https://smallstep.com/docs/step-ca/configuration/),
[OpenBao certificate auth](https://openbao.org/docs/auth/cert/),
[SPIRE](https://github.com/spiffe/spire),
[SPIFFE Helper configuration](https://github.com/spiffe/spiffe-helper/tree/v0.12.4).
