# Caddy certificate options

These are options for a future Caddy deployment. The current Security
deployment uses native TLS and does not run Caddy. Booeluo Distribution owns the
public ingress. Keep Keycloak administration and OpenBao off the public route.

| Need | Caddy option | Trust |
| --- | --- | --- |
| Use a certificate from an existing CA | `tls /run/caddy/tls/fullchain.pem /run/caddy/tls/leaf.key` | Clients trust the issuing CA. The private key stays with this Caddy instance. |
| Issue a certificate for a local name | `tls internal` | Caddy creates a local CA. Clients must trust its root explicitly. Use only for qualified local use until CA key storage and recovery are approved. |
| Use OpenBao for leaf certificates | Obtain a signed leaf from OpenBao, then load it with `tls <cert-file> <key-file>`. | Clients trust the OpenBao application CA. Reload Caddy after replacing the leaf and verify the HTTPS connection with the new certificate. |

## Give another project’s Caddy its own leaf

1. Generate the private key and a certificate signing request (CSR) in that
   project's protected runtime.
2. Have an authorized workload submit the CSR to a dedicated OpenBao PKI role
   that allows only that project's DNS names. The CA returns the signed leaf
   and its issuer chain. Keep the private key at the project.
3. Mount the leaf and intermediate chain as `fullchain.pem` and the private
   key as `leaf.key`. On rotation, update both, reload Caddy, and check the
   connection before retiring the old certificate.

Use a different key and leaf for each Caddy instance. A leaf is a server
identity; it cannot sign another project's certificates or act as a CA.
Private keys go on protected tmpfs under the current storage policy.

## Keep OpenBao certificate login separate

For OpenBao's [operator login](first-login.md#openbao-sign-in-with-your-operator-certificate),
the API client must reach OpenBao's TLS listener directly. If Caddy
terminates that TLS connection, OpenBao sees Caddy's upstream certificate
instead of the operator's certificate. Do not use a shared Caddy certificate
as the operator identity. Any future OpenBao UI or proxy design needs a
separate login and trust review.

See [Caddy TLS configuration](https://caddyserver.com/docs/caddyfile/directives/tls)
and [OpenBao PKI](https://openbao.org/docs/secrets/pki/).
