ui = false
disable_mlock = true
api_addr = "https://127.0.0.1:18200"
cluster_addr = "https://127.0.0.1:8201"

storage "raft" {
  path    = "/bao/state"
  node_id = "security-vault"
}

listener "tcp" {
  address                         = "0.0.0.0:8200"
  cluster_address                 = "127.0.0.1:8201"
  tls_cert_file                   = "/run/security/current/server.crt"
  tls_key_file                    = "/run/security/current/server.key"
  tls_client_ca_file              = "/run/security/transport-ca.crt"
  tls_require_and_verify_client_cert = true
  tls_min_version                 = "tls12"
}

audit "file" "security-audit" {
  options {
    file_path = "/bao/state/audit.log"
    mode      = "0600"
  }
}
