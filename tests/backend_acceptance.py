#!/usr/bin/env python3
"""Live peer interoperability acceptance against real pinned booeluo-backend (8603d00)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
from urllib import parse

from acceptance import (
    ConnectProxy, HTTP, Stack, b64, check, command, create_ca, leaf, podman, port, tls_context, totp_code, wait, write,
)
from core_acceptance import (
    ACCESS_TOKEN_TYPE, BACKEND_SPIFFE_URI, CORE_REVISION, CoreStack, EXECUTION_GRANT_TYPE,
    FIXTURE_SUBJECT, Form, OTHER_SPIFFE_URI, jwt_parts,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pki
import securityctl

BACKEND_REVISION = (
    os.getenv("BACKEND_EXPECTED_SHA", "").strip()
    or "8603d00153e7bba30f559b9ec20da25fe8ebc188b7281b012dae1c715d54c2ac"
)
CORE_SPIFFE_URI = "spiffe://security.example.internal/workload/core"

GO_PROBE_MAIN = r'''package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sukanemoero/booeluo-backend/internal/core/federation"
	"github.com/sukanemoero/booeluo-backend/internal/core/secrets"
	"github.com/sukanemoero/booeluo-backend/internal/infrastructure/coreclient"
	"github.com/sukanemoero/booeluo-backend/internal/infrastructure/peertls"
	"github.com/sukanemoero/booeluo-backend/internal/infrastructure/securityclient"
)

type transportReq struct {
	Mode              string `json:"mode"`
	ProxyURL          string `json:"proxy_url"`
	CAFile            string `json:"ca_file"`
	CertFile          string `json:"cert_file"`
	KeyFile           string `json:"key_file"`
	ServerName        string `json:"server_name"`
	RequiredSPIFFESAN string `json:"required_spiffe_san"`
}

func (t transportReq) toConfig() peertls.Config {
	mode := federation.TransportModeNativeTLS
	if t.Mode != "" {
		mode = federation.TransportMode(t.Mode)
	}
	return peertls.Config{
		Mode:              mode,
		ProxyURL:          t.ProxyURL,
		CAFile:            t.CAFile,
		CertFile:          t.CertFile,
		KeyFile:           t.KeyFile,
		ServerName:        t.ServerName,
		RequiredSPIFFESAN: t.RequiredSPIFFESAN,
	}
}

type probeRequest struct {
	Action           string       `json:"action"`
	Issuer           string       `json:"issuer"`
	TokenURL         string       `json:"token_url"`
	JWKSURL          string       `json:"jwks_url"`
	ClientID         string       `json:"client_id"`
	ExpectedAudience string       `json:"expected_audience"`
	ExpectedScope    string       `json:"expected_scope"`
	RequiredACR      string       `json:"required_acr"`
	SubjectToken     string       `json:"subject_token"`
	RawToken         string       `json:"raw_token"`
	CoreResourceID   int64        `json:"core_resource_id"`
	CoreRevisionID   int64        `json:"core_revision_id"`
	CoreJobID        string       `json:"core_job_id"`
	GrantOutFile     string       `json:"grant_out_file"`
	Address          string       `json:"address"`
	CertRole         string       `json:"cert_role"`
	KVMount          string       `json:"kv_mount"`
	KVPrefix         string       `json:"kv_prefix"`
	SecretKey        string       `json:"secret_key"`
	CredentialRef    string       `json:"credential_ref"`
	Version          int          `json:"version"`
	BaseURL          string       `json:"base_url"`
	GrantToken       string       `json:"grant_token"`
	Transport        transportReq `json:"transport"`
}

type probeResponse struct {
	OK                 bool     `json:"ok"`
	ErrorKind          string   `json:"error_kind,omitempty"`
	Error              string   `json:"error,omitempty"`
	JTI                string   `json:"jti,omitempty"`
	Issuer             string   `json:"issuer,omitempty"`
	Subject            string   `json:"subject,omitempty"`
	Audience           string   `json:"audience,omitempty"`
	ClientID           string   `json:"client_id,omitempty"`
	Scope              string   `json:"scope,omitempty"`
	ACR                string   `json:"acr,omitempty"`
	ActorSub           string   `json:"actor_sub,omitempty"`
	CoreResourceID     int64    `json:"core_resource_id,omitempty"`
	CoreRevisionID     int64    `json:"core_revision_id,omitempty"`
	CoreJobID          string   `json:"core_job_id,omitempty"`
	TTLSeconds         int64    `json:"ttl_seconds,omitempty"`
	Version            int      `json:"version,omitempty"`
	SecretSHA256       string   `json:"secret_sha256,omitempty"`
	SnapshotID         string   `json:"snapshot_id,omitempty"`
	JobID              string   `json:"job_id,omitempty"`
	StrategyRevisionID int64    `json:"strategy_revision_id,omitempty"`
	CredentialRefs     []string `json:"credential_refs,omitempty"`
}

func classifyErr(err error) string {
	switch {
	case errors.Is(err, federation.ErrInsufficientAssurance):
		return "insufficient_assurance"
	case errors.Is(err, federation.ErrWrongAudience):
		return "wrong_audience"
	case errors.Is(err, federation.ErrInsufficientScope):
		return "insufficient_scope"
	case errors.Is(err, federation.ErrTokenExpired):
		return "token_expired"
	case errors.Is(err, federation.ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, federation.ErrInvalidToken):
		return "invalid_token"
	case errors.Is(err, federation.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, federation.ErrForbidden):
		return "forbidden"
	case errors.Is(err, federation.ErrGrantConsumed):
		return "grant_consumed"
	case errors.Is(err, federation.ErrRevisionOrResourceNotFound):
		return "not_found"
	case errors.Is(err, federation.ErrSecretDenied):
		return "secret_denied"
	case errors.Is(err, federation.ErrSecretVersionMissing):
		return "secret_version_missing"
	case errors.Is(err, federation.ErrSecurityUnavailable):
		return "security_unavailable"
	case errors.Is(err, federation.ErrCoreUnavailable):
		return "core_unavailable"
	default:
		return "other"
	}
}

func emit(resp probeResponse) {
	enc, _ := json.Marshal(resp)
	fmt.Println(string(enc))
}

func shaHex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: security-peer-probe <request.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		emit(probeResponse{OK: false, ErrorKind: "other", Error: err.Error()})
		os.Exit(1)
	}
	var req probeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		emit(probeResponse{OK: false, ErrorKind: "other", Error: err.Error()})
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	switch req.Action {
	case "delegate":
		client, err := securityclient.NewDelegationClient(securityclient.DelegationConfig{
			Issuer:           req.Issuer,
			TokenURL:         req.TokenURL,
			JWKSURL:          req.JWKSURL,
			ClientID:         req.ClientID,
			ExpectedAudience: req.ExpectedAudience,
			ExpectedScope:    req.ExpectedScope,
			RequiredACR:      req.RequiredACR,
			Transport:        req.Transport.toConfig(),
		})
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		grant, err := client.RequestExecutionGrant(ctx, federation.DelegationRequest{
			SubjectToken:   secrets.New(req.SubjectToken),
			CoreResourceID: req.CoreResourceID,
			CoreRevisionID: req.CoreRevisionID,
			CoreJobID:      req.CoreJobID,
		})
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		if req.GrantOutFile != "" {
			if err := os.WriteFile(req.GrantOutFile, []byte(grant.AccessToken.Reveal()), 0o600); err != nil {
				emit(probeResponse{OK: false, ErrorKind: "other", Error: err.Error()})
				return
			}
		}
		emit(probeResponse{
			OK:             true,
			JTI:            grant.JTI,
			Issuer:         grant.Issuer,
			Subject:        grant.Subject,
			Audience:       grant.Audience,
			ClientID:       grant.ClientID,
			Scope:          grant.Scope,
			ACR:            grant.ACR,
			ActorSub:       grant.ActorSub,
			CoreResourceID: grant.CoreResourceID,
			CoreRevisionID: grant.CoreRevisionID,
			CoreJobID:      grant.CoreJobID,
			TTLSeconds:     int64(grant.ExpiresAt.Sub(grant.IssuedAt).Seconds()),
		})

	case "openbao-resolve":
		client, err := securityclient.NewOpenBaoClient(securityclient.OpenBaoConfig{
			Address:   req.Address,
			CertMount: "cert",
			CertRole:  req.CertRole,
			KVMount:   req.KVMount,
			KVPrefix:  req.KVPrefix,
			SecretKey: req.SecretKey,
			Transport: req.Transport.toConfig(),
		})
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		mat, err := client.ResolvePinned(ctx, req.CredentialRef, req.Version)
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		emit(probeResponse{OK: true, Version: mat.Version, SecretSHA256: shaHex(mat.Value.Reveal())})

	case "openbao-watch-rotation":
		client, err := securityclient.NewOpenBaoClient(securityclient.OpenBaoConfig{
			Address:   req.Address,
			CertMount: "cert",
			CertRole:  req.CertRole,
			KVMount:   req.KVMount,
			KVPrefix:  req.KVPrefix,
			SecretKey: req.SecretKey,
			Transport: req.Transport.toConfig(),
		})
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			os.Exit(1)
		}
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "quit" {
				return
			}
			callCtx, callCancel := context.WithTimeout(context.Background(), 10*time.Second)
			mat, err := client.ResolvePinned(callCtx, req.CredentialRef, req.Version)
			callCancel()
			if err != nil {
				emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			} else {
				emit(probeResponse{OK: true, Version: mat.Version, SecretSHA256: shaHex(mat.Value.Reveal())})
			}
		}

	case "oidc-verify":
		verifier, err := securityclient.NewOIDCVerifier(securityclient.OIDCConfig{
			Issuer:           req.Issuer,
			JWKSURL:          req.JWKSURL,
			ExpectedAudience: req.ExpectedAudience,
			Transport:        req.Transport.toConfig(),
		})
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		vt, err := verifier.VerifyAccessToken(ctx, req.RawToken)
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		emit(probeResponse{
			OK: true, Issuer: vt.Issuer, Subject: vt.Subject, Audience: vt.Audience, ClientID: vt.ClientID,
		})

	case "core-redeem":
		client, err := coreclient.New(coreclient.Config{
			BaseURL:   req.BaseURL,
			Transport: req.Transport.toConfig(),
		})
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		snap, err := client.RedeemExecutionSnapshot(ctx, secrets.New(req.GrantToken))
		if err != nil {
			emit(probeResponse{OK: false, ErrorKind: classifyErr(err), Error: err.Error()})
			return
		}
		var refs []string
		for _, rev := range snap.Revisions {
			if rev.Kind == "connection" {
				var cs federation.ConnectionSettings
				if err := json.Unmarshal(rev.Settings, &cs); err == nil && cs.CredentialRef != "" {
					refs = append(refs, cs.CredentialRef)
				}
			}
		}
		emit(probeResponse{
			OK:                 true,
			SnapshotID:         snap.SnapshotID,
			JobID:              snap.JobID,
			StrategyRevisionID: snap.StrategyRevisionID,
			CredentialRefs:     refs,
		})

	default:
		emit(probeResponse{OK: false, ErrorKind: "other", Error: "unknown action"})
		os.Exit(2)
	}
}
'''


def find_go_binary():
    go_mod_cache = subprocess.run(["go", "env", "GOMODCACHE"], capture_output=True, text=True, check=True).stdout.strip()
    cached = Path(go_mod_cache) / "golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go"
    if cached.is_file():
        return str(cached)
    found = shutil.which("go")
    if not found:
        raise RuntimeError("go binary is required for Backend peer interoperability acceptance")
    return found


def build_backend_probe(scratch, backend_source):
    src_copy = scratch / "backend-src"
    shutil.copytree(
        backend_source, src_copy,
        ignore=shutil.ignore_patterns(".git", "bin", ".tmp"),
    )
    probe_dir = src_copy / "cmd/security-peer-probe"
    probe_dir.mkdir(parents=True, mode=0o700)
    (probe_dir / "main.go").write_text(GO_PROBE_MAIN, encoding="utf-8")
    probe_bin = scratch / "security-peer-probe"
    go_bin = find_go_binary()
    env = os.environ.copy()
    env["GOPROXY"] = "off"
    env["GOTOOLCHAIN"] = "local"
    proc = subprocess.run(
        [go_bin, "build", "-o", str(probe_bin), "./cmd/security-peer-probe"],
        cwd=src_copy, env=env, capture_output=True, text=True, timeout=120, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"failed to compile real booeluo-backend probe: {proc.stderr}")
    probe_bin.chmod(0o700)
    return probe_bin


def run_probe(probe_bin, scratch, payload):
    req_file = scratch / f"probe-req-{secrets.token_hex(6)}.json"
    write(req_file, json.dumps(payload))
    try:
        proc = subprocess.run([str(probe_bin), str(req_file)], capture_output=True, text=True, timeout=30, check=False)
        if not proc.stdout.strip():
            raise RuntimeError(f"backend probe returned no output (rc={proc.returncode}): {proc.stderr}")
        return json.loads(proc.stdout.splitlines()[-1])
    finally:
        req_file.unlink(missing_ok=True)


def openbao_peer_acceptance(stack, probe_bin):
    """Exercise real booeluo-backend OpenBaoClient & peertls against real securityctl-bootstrapped OpenBao."""
    scratch = stack.directory / "bao-peer"
    scratch.mkdir(mode=0o700)
    vault_rt = scratch / "vault"
    vault_rt.mkdir(mode=0o700)
    raft_state = scratch / "raft"
    raft_state.mkdir(mode=0o700)
    unseal_dir = scratch / "unseal"
    unseal_dir.mkdir(mode=0o700)
    gpg_home = scratch / "gpg"
    gpg_home.mkdir(mode=0o700)

    ca_old = create_ca(scratch, "bao-ca-old")
    ca_new = create_ca(scratch, "bao-ca-new")
    rogue_ca = create_ca(scratch, "bao-ca-rogue")
    overlap_pem = ca_old.with_suffix(".crt").read_text() + ca_new.with_suffix(".crt").read_text()
    overlap_ca = scratch / "bao-ca-overlap.crt"
    write(overlap_ca, overlap_pem)

    server_src = scratch / "server-src"
    server_src.mkdir(mode=0o700)
    leaf(server_src / "server", "vault", ca_old, "serverAuth", "IP:127.0.0.1")
    shutil.copyfile(overlap_ca, server_src / "ca.crt")
    (server_src / "ca.crt").chmod(0o600)
    pki.activate(server_src, vault_rt, "server", "127.0.0.1")
    shutil.copyfile(overlap_ca, vault_rt / "transport-ca.crt")
    (vault_rt / "transport-ca.crt").chmod(0o600)

    leaf(scratch / "operator", "operator", ca_new, "clientAuth", "URI:spiffe://security.example.internal/workload/operator")
    leaf(scratch / "backend-old", "backend-old", ca_old, "clientAuth", f"URI:{BACKEND_SPIFFE_URI}")
    leaf(scratch / "backend-new", "backend-new", ca_new, "clientAuth", f"URI:{BACKEND_SPIFFE_URI}")
    leaf(scratch / "backend-rogue", "backend-rogue", rogue_ca, "clientAuth", f"URI:{BACKEND_SPIFFE_URI}")
    leaf(scratch / "core-wl", "core-wl", ca_new, "clientAuth", f"URI:{CORE_SPIFFE_URI}")
    leaf(scratch / "frontend-wl", "frontend-wl", ca_new, "clientAuth", f"URI:{OTHER_SPIFFE_URI}")
    for stem in ("operator", "backend-old", "backend-new", "backend-rogue", "core-wl", "frontend-wl"):
        (scratch / f"{stem}.crt").chmod(0o600)
        (scratch / f"{stem}.key").chmod(0o600)

    host_port = port()
    url = f"https://127.0.0.1:{host_port}"
    hcl = (pki.ROOT / "deploy/openbao/bao-pki.hcl").read_text().replace("https://127.0.0.1:18200", url)
    write(vault_rt / "bao.hcl", hcl)
    stack.entry_args = {"openbao": ["server", "-config=/run/security/bao.hcl"]}
    vault_name = stack.start(
        "openbao", stack.network("bao-peer"),
        "--entrypoint", "/usr/bin/bao",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m",
        "--volume", f"{vault_rt}:/run/security:ro,Z",
        "--volume", f"{raft_state}:/bao/state:rw,Z",
        publish=f"{host_port}:8200", instance="bao-peer",
    )

    gpg = ("gpg", "--homedir", str(gpg_home), "--batch", "--no-tty")
    command(*gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--quick-generate-key", "Backend Peer Acceptance", "rsa2048", "default", "1d", stdin=b"\n")
    fpr = next(line.split(":")[9] for line in command(*gpg, "--with-colons", "--list-keys").splitlines()
               if line.startswith("fpr:"))
    command(*gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--quick-add-key", fpr, "rsa2048", "encr", "1d", stdin=b"\n")
    gpg_pub = scratch / "gpg.pub"
    command(*gpg, "--output", str(gpg_pub), "--export", fpr)
    gpg_pub.chmod(0o600)

    workloads_file = scratch / "workloads.json"
    write(workloads_file, json.dumps({"workloads": [
        {
            "name": "backend-provider-reader",
            "uri_san": BACKEND_SPIFFE_URI,
            "ca_file": str(overlap_ca),
            "secret_paths": ["providers/backend_provider_v1"],
            "token_ttl": 300,
            "token_max_ttl": 600,
        },
        {
            "name": "core-workload",
            "uri_san": CORE_SPIFFE_URI,
            "ca_file": str(overlap_ca),
            "secret_paths": ["core-meta"],
        },
        {
            "name": "frontend-workload",
            "uri_san": OTHER_SPIFFE_URI,
            "ca_file": str(overlap_ca),
            "secret_paths": ["frontend-meta"],
        },
    ]}))
    env = {
        "SECURITY_VAULT_URL": url,
        "SECURITY_VAULT_CA": str(overlap_ca),
        "SECURITY_VAULT_OPERATOR_CERT": str(scratch / "operator.crt"),
        "SECURITY_VAULT_OPERATOR_KEY": str(scratch / "operator.key"),
        "SECURITY_VAULT_WORKLOADS": str(workloads_file),
        "SECURITY_UNSEAL_DIR": str(unseal_dir),
        "SECURITY_GPG_HOME": str(gpg_home),
        "SECURITY_GPG_PUBLIC_KEY": str(gpg_pub),
        "SECURITY_GPG_FINGERPRINT": fpr,
    }
    try:
        with patch.dict(os.environ, env):
            with securityctl.locked(unseal_dir):
                securityctl.ensure_vault(unseal_dir, securityctl.Vault(), bootstrap=True)

        op = HTTP(url, tls_context(overlap_ca, scratch / "operator"))
        op_tok = op.json("/v1/auth/cert/login", data={"name": "security-operator"})["auth"]["client_token"]
        secret_v1 = "sk-provider-v1-" + secrets.token_hex(12)
        secret_v2 = "sk-provider-v2-" + secrets.token_hex(12)
        op.json("/v1/kv/data/providers/backend_provider_v1", data={"data": {"api_key": secret_v1}}, token=op_tok)
        op.json("/v1/kv/data/providers/backend_provider_v1", data={"data": {"api_key": secret_v2}}, token=op_tok)
        op.json("/v1/kv/data/core-meta", data={"data": {"api_key": "core-only"}}, token=op_tok)
        op.json("/v1/kv/data/frontend-meta", data={"data": {"api_key": "frontend-only"}}, token=op_tok)

        def sha(val):
            return hashlib.sha256(val.encode()).hexdigest()

        base_bao = {
            "action": "openbao-resolve",
            "address": url,
            "cert_role": "backend-provider-reader",
            "kv_mount": "kv",
            "kv_prefix": "providers",
            "secret_key": "api_key",
            "credential_ref": "security:backend_provider_v1",
            "version": 1,
            "transport": {
                "mode": "native_tls",
                "ca_file": str(overlap_ca),
                "cert_file": str(scratch / "backend-old.crt"),
                "key_file": str(scratch / "backend-old.key"),
                "required_spiffe_san": BACKEND_SPIFFE_URI,
            },
        }
        r1 = run_probe(probe_bin, scratch, base_bao)
        r2 = run_probe(probe_bin, scratch, base_bao | {"version": 2})
        check(
            r1["ok"] and r1["version"] == 1 and r1["secret_sha256"] == sha(secret_v1)
            and r2["ok"] and r2["version"] == 2 and r2["secret_sha256"] == sha(secret_v2),
            "Real booeluo-backend OpenBaoClient resolves exact pinned KV v2 provider secret versions over mTLS",
        )

        # Operator soft-deletes v1 without root token -> Backend rejects v1 cleanly while v2 stays readable
        op.json("/v1/kv/delete/providers/backend_provider_v1", 204, data={"versions": [1]}, token=op_tok)
        op.json("/v1/auth/token/revoke-self", 204, data={}, token=op_tok)
        r1_del = run_probe(probe_bin, scratch, base_bao)
        r2_ok = run_probe(probe_bin, scratch, base_bao | {"version": 2})
        check(
            not r1_del["ok"] and r1_del["error_kind"] == "secret_version_missing"
            and r2_ok["ok"] and r2_ok["secret_sha256"] == sha(secret_v2),
            "Real booeluo-backend OpenBaoClient fails closed on soft-deleted version and keeps active pinned version",
        )

        # Cross-workload secret access denials
        cross_core_path = run_probe(probe_bin, scratch, base_bao | {
            "kv_prefix": "", "credential_ref": "security:core-meta", "version": 1,
        })
        cross_frontend_path = run_probe(probe_bin, scratch, base_bao | {
            "kv_prefix": "", "credential_ref": "security:frontend-meta", "version": 1,
        })
        core_impersonate = run_probe(probe_bin, scratch, base_bao | {
            "version": 2,
            "transport": base_bao["transport"] | {
                "cert_file": str(scratch / "core-wl.crt"),
                "key_file": str(scratch / "core-wl.key"),
                "required_spiffe_san": CORE_SPIFFE_URI,
            },
        })
        core_cross_read = run_probe(probe_bin, scratch, base_bao | {
            "cert_role": "core-workload", "version": 2,
            "transport": base_bao["transport"] | {
                "cert_file": str(scratch / "core-wl.crt"),
                "key_file": str(scratch / "core-wl.key"),
                "required_spiffe_san": CORE_SPIFFE_URI,
            },
        })
        frontend_impersonate = run_probe(probe_bin, scratch, base_bao | {
            "version": 2,
            "transport": base_bao["transport"] | {
                "cert_file": str(scratch / "frontend-wl.crt"),
                "key_file": str(scratch / "frontend-wl.key"),
                "required_spiffe_san": OTHER_SPIFFE_URI,
            },
        })
        frontend_cross_read = run_probe(probe_bin, scratch, base_bao | {
            "cert_role": "frontend-workload", "version": 2,
            "transport": base_bao["transport"] | {
                "cert_file": str(scratch / "frontend-wl.crt"),
                "key_file": str(scratch / "frontend-wl.key"),
                "required_spiffe_san": OTHER_SPIFFE_URI,
            },
        })
        rogue_backend = run_probe(probe_bin, scratch, base_bao | {
            "version": 2,
            "transport": base_bao["transport"] | {
                "cert_file": str(scratch / "backend-rogue.crt"),
                "key_file": str(scratch / "backend-rogue.key"),
            },
        })
        check(
            all(not r["ok"] and r["error_kind"] == "secret_denied" for r in (
                cross_core_path, cross_frontend_path, core_cross_read, frontend_cross_read,
            ))
            and all(
                not r["ok"] and (r["error_kind"] == "secret_denied" or "HTTP 400" in r.get("error", ""))
                for r in (core_impersonate, frontend_impersonate)
            )
            and not rogue_backend["ok"],
            "Real booeluo-backend OpenBaoClient enforces secret cross-access denial for Core, Frontend, and rogue CA certs",
        )

        # Live OpenBao server leaf rotation + CA overlap against ONE long-lived Backend peertls.Reloader process
        watch_req = scratch / "watch-req.json"
        client_cert_live = scratch / "live-client.crt"
        client_key_live = scratch / "live-client.key"
        ca_live = scratch / "live-ca.crt"
        shutil.copyfile(scratch / "backend-old.crt", client_cert_live)
        shutil.copyfile(scratch / "backend-old.key", client_key_live)
        shutil.copyfile(overlap_ca, ca_live)
        write(watch_req, json.dumps(base_bao | {
            "action": "openbao-watch-rotation",
            "version": 2,
            "transport": {
                "mode": "native_tls",
                "ca_file": str(ca_live),
                "cert_file": str(client_cert_live),
                "key_file": str(client_key_live),
                "required_spiffe_san": BACKEND_SPIFFE_URI,
            },
        }))
        watcher = subprocess.Popen(
            [str(probe_bin), str(watch_req)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            def step_watch():
                watcher.stdin.write("check\n")
                watcher.stdin.flush()
                line = watcher.stdout.readline()
                assert line, f"watcher exited: {watcher.stderr.read()}"
                return json.loads(line)

            before_rot = step_watch()
            assert before_rot["ok"] and before_rot["secret_sha256"] == sha(secret_v2)

            # Rotate OpenBao server leaf to ca_new + SIGHUP, and rotate client cert to ca_new in-place
            time.sleep(0.05)
            leaf(server_src / "server", "vault", ca_new, "serverAuth", "IP:127.0.0.1")
            pki.activate(server_src, vault_rt, "server", "127.0.0.1")
            podman("kill", "--signal=HUP", vault_name)
            shutil.copyfile(scratch / "backend-new.crt", client_cert_live)
            shutil.copyfile(scratch / "backend-new.key", client_key_live)
            os.utime(client_cert_live, None)
            os.utime(client_key_live, None)
            after_leaf_rot = wait(lambda: _assert_ok(step_watch(), sha(secret_v2)))
            assert after_leaf_rot["ok"]

            # Retire ca_old from OpenBao transport trust, restart and unseal via securityctl
            new_root = ca_new.with_suffix(".crt")
            shutil.copyfile(new_root, vault_rt / "transport-ca.crt")
            (vault_rt / "transport-ca.crt").chmod(0o600)
            shutil.copyfile(new_root, ca_live)
            os.utime(ca_live, None)
            stack.stop(vault_name)
            podman("start", vault_name)
            with patch.dict(os.environ, env | {"SECURITY_VAULT_CA": str(new_root)}):
                with securityctl.locked(unseal_dir):
                    securityctl.ensure_vault(unseal_dir, securityctl.Vault(), bootstrap=False)
            after_ca_retire = step_watch()
            assert after_ca_retire["ok"] and after_ca_retire["secret_sha256"] == sha(secret_v2)
            watcher.stdin.write("quit\n")
            watcher.stdin.flush()
            watcher.wait(timeout=10)
        finally:
            if watcher.poll() is None:
                watcher.kill()
        old_ca_rejected = run_probe(probe_bin, scratch, base_bao | {
            "version": 2,
            "transport": {
                "mode": "native_tls",
                "ca_file": str(ca_new.with_suffix(".crt")),
                "cert_file": str(scratch / "backend-old.crt"),
                "key_file": str(scratch / "backend-old.key"),
                "required_spiffe_san": BACKEND_SPIFFE_URI,
            },
        })
        check(
            not old_ca_rejected["ok"],
            "Real booeluo-backend peertls.Reloader survives live OpenBao SIGHUP/CA overlap and old CA is rejected after retirement",
        )

        # Real Backend peertls explicit_proxy mode against real OpenBao: works through proxy, fails closed on proxy stop
        proxy = ConnectProxy()
        try:
            proxied_ok = run_probe(probe_bin, scratch, base_bao | {
                "version": 2,
                "transport": {
                    "mode": "explicit_proxy",
                    "proxy_url": proxy.url,
                    "ca_file": str(ca_new.with_suffix(".crt")),
                    "cert_file": str(scratch / "backend-new.crt"),
                    "key_file": str(scratch / "backend-new.key"),
                    "required_spiffe_san": BACKEND_SPIFFE_URI,
                },
            })
            assert proxied_ok["ok"] and proxied_ok["secret_sha256"] == sha(secret_v2) and proxy.requests >= 1
        finally:
            proxy.stop()
        proxied_down = run_probe(probe_bin, scratch, base_bao | {
            "version": 2,
            "transport": {
                "mode": "explicit_proxy",
                "proxy_url": proxy.url,
                "ca_file": str(ca_new.with_suffix(".crt")),
                "cert_file": str(scratch / "backend-new.crt"),
                "key_file": str(scratch / "backend-new.key"),
                "required_spiffe_san": BACKEND_SPIFFE_URI,
            },
        })
        check(
            not proxied_down["ok"] and proxied_down["error_kind"] == "security_unavailable",
            "Real booeluo-backend OpenBaoClient explicit_proxy mode verifies end-to-end mTLS and fails closed without direct bypass",
        )
        return {
            "url": url,
            "ca_file": str(ca_new.with_suffix(".crt")),
            "cert_file": str(scratch / "backend-new.crt"),
            "key_file": str(scratch / "backend-new.key"),
            "secret_v2_sha256": sha(secret_v2),
            "gpg_home": gpg_home,
        }
    finally:
        pass


def _assert_ok(resp, expected_sha):
    assert resp["ok"] and resp["secret_sha256"] == expected_sha
    return resp


def delegation_and_chain_acceptance(stack, probe_bin, bao_info, core_source=None, core_image=None):
    """Exercise real booeluo-backend DelegationClient, OIDCVerifier, and Core redemption."""
    scratch = stack.directory
    origin_core = f"https://localhost:{port()}"
    browser_cb = origin_core + "/core/auth/callback"
    api_cb = origin_core + "/api/auth/callback"
    bridge = stack.network("backend-peer")

    auth = scratch / "auth"
    db = scratch / "db"
    auth.mkdir(mode=0o700)
    db.mkdir(mode=0o700)
    (auth / "import").mkdir(mode=0o700)
    dbdata = scratch / "pgdata"
    dbdata.mkdir(mode=0o700)

    dbca = create_ca(scratch, "db-transport")
    authca = create_ca(scratch, "auth-transport")
    wl_ca_old = create_ca(scratch, "wl-mtls-old")
    wl_ca_new = create_ca(scratch, "wl-mtls-new")
    wl_ca_rogue = create_ca(scratch, "wl-mtls-rogue")
    wl_overlap = scratch / "wl-overlap.pem"
    write(wl_overlap, wl_ca_old.with_suffix(".crt").read_text() + wl_ca_new.with_suffix(".crt").read_text())

    leaf(db / "server", "security-db", dbca, "serverAuth", "DNS:security-db")
    leaf(auth / "db-client", "keycloak", dbca, "clientAuth")
    leaf(auth / "server", "localhost", authca, "serverAuth", "DNS:localhost,DNS:fixture-idp")
    leaf(scratch / "be-kc-old", "core-backend-execution", wl_ca_old, "clientAuth", f"URI:{BACKEND_SPIFFE_URI}")
    leaf(scratch / "be-kc-new", "core-backend-execution", wl_ca_new, "clientAuth", f"URI:{BACKEND_SPIFFE_URI}")
    leaf(scratch / "be-kc-rogue", "core-backend-execution", wl_ca_rogue, "clientAuth", f"URI:{BACKEND_SPIFFE_URI}")
    leaf(scratch / "fe-kc", "core-backend-execution", wl_ca_new, "clientAuth", f"URI:{OTHER_SPIFFE_URI}")

    ts_pw_val = secrets.token_urlsafe(24)
    ts_pw_file = scratch / "truststore.pw"
    write(ts_pw_file, ts_pw_val + "\n")
    pki.build_truststore(wl_overlap, auth / "workload-truststore.p12", ts_pw_file)

    command("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(auth / "db-client.key"),
            "-outform", "DER", "-out", str(auth / "db-client.der"))
    shutil.copyfile(dbca.with_suffix(".crt"), auth / "db-ca.crt")
    shutil.copyfile(dbca.with_suffix(".crt"), db / "client-ca.crt")
    shutil.copyfile(pki.ROOT / "deploy/postgres/pg_hba.conf", db / "pg_hba.conf")
    write(db / "bootstrap-password", secrets.token_urlsafe(32))
    init_sql = scratch / "init-keycloak.sql"
    shutil.copyfile(pki.ROOT / "deploy/postgres/init-keycloak.sql", init_sql)
    init_sql.chmod(0o600)

    kc_port = port()
    kc_origin = f"https://localhost:{kc_port}"
    password = secrets.token_urlsafe(32)
    admin_password = secrets.token_urlsafe(32)
    api_secret = secrets.token_urlsafe(32)
    realm = json.loads((pki.ROOT / "deploy/keycloak/realm.json").read_text())
    for client in realm["clients"]:
        if client["clientId"] == "core-browser":
            client["redirectUris"] = [browser_cb]
            client["attributes"]["post.logout.redirect.uris"] = browser_cb
        elif client["clientId"] == "core-api-client":
            client["secret"] = api_secret
            client["redirectUris"] = [api_cb]
            client["attributes"]["post.logout.redirect.uris"] = api_cb
    realm["users"] = [
        {
            "id": FIXTURE_SUBJECT, "username": "fixture-user", "enabled": True,
            "firstName": "Fixture", "lastName": "User", "email": "fixture@example.invalid",
            "emailVerified": True, "credentials": [{"type": "password", "value": password}],
        },
        {
            "id": "e7a2b419-5c3a-4f9e-9b18-8c42d1a06f3e", "username": "rotate-user", "enabled": True,
            "firstName": "Rotate", "lastName": "User", "email": "rotate@example.invalid",
            "emailVerified": True, "requiredActions": ["CONFIGURE_TOTP"],
            "credentials": [{"type": "password", "value": password}],
        },
    ]
    write(auth / "import/booeluo-realm.json", json.dumps(realm))
    kc_conf = (pki.ROOT / "deploy/keycloak/keycloak.conf.example").read_text().replace("https://localhost:18443", kc_origin)
    kc_conf += (
        f"\nhttps-client-auth=request\n"
        f"https-trust-store-file=/run/security/workload-truststore.p12\n"
        f"https-trust-store-password={ts_pw_val}\n"
        f"https-trust-store-type=PKCS12\n"
        f"bootstrap-admin-username=fixture-admin\n"
        f"bootstrap-admin-password={admin_password}\n"
    )
    write(auth / "keycloak.conf", kc_conf)

    stack.entry_args = {
        "db": stack.unit("db")["Exec"].split(),
        "keycloak": stack.unit("keycloak")["Exec"].split(),
    }
    id_net = stack.network("identity")
    dbname = stack.start(
        "db", id_net, "--network-alias", "security-db",
        "--env", "POSTGRES_PASSWORD_FILE=/run/security/bootstrap-password",
        "--env", "POSTGRES_INITDB_ARGS=--auth-local=peer --auth-host=scram-sha-256",
        "--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,noexec,mode=1777,size=16m",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=16m",
        "--volume", f"{db}:/run/security:ro,Z", "--volume", f"{dbdata}:/var/lib/postgresql/data:rw,Z",
        "--volume", f"{init_sql}:/docker-entrypoint-initdb.d/10-keycloak.sql:ro,Z",
    )
    wait(lambda: podman("exec", dbname, "pg_isready", "-U", "postgres"))
    wait(lambda: podman("exec", dbname, "pg_isready", "-h", "127.0.0.1"))
    idp = stack.start(
        "keycloak", id_net, "--network", f"{bridge}:alias=fixture-idp",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m",
        "--tmpfs", "/opt/keycloak/data:rw,nosuid,nodev,noexec,mode=1777,size=64m",
        "--volume", f"{auth}:/run/security:ro,Z",
        "--volume", f"{auth / 'import'}:/opt/keycloak/data/import:ro,Z",
        publish=f"{kc_port}:8443",
    )

    auth_ca_crt = authca.with_suffix(".crt")
    issuer = kc_origin + "/realms/booeluo"
    oidc = issuer + "/protocol/openid-connect"
    browser = HTTP(kc_origin, tls_context(auth_ca_crt), cookies=True)
    plain = HTTP(kc_origin, tls_context(auth_ca_crt))
    wait(lambda: browser.json(issuer + "/.well-known/openid-configuration"))

    def login_oidc(client_http, client_id, redirect_uri, scope, *, username="fixture-user", acr_values=None, otp_secret=None, otp_offset=0):
        verifier = secrets.token_urlsafe(48)
        qp = {
            "client_id": client_id, "redirect_uri": redirect_uri, "scope": scope,
            "response_type": "code", "state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "code_challenge_method": "S256",
            "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()),
        }
        if acr_values:
            qp["acr_values"] = acr_values
        headers, html = client_http.call(oidc + "/auth?" + parse.urlencode(qp), (200, 302))
        enrolled = otp_secret
        for _ in range(4):
            if "Location" in headers:
                loc = parse.urlsplit(headers["Location"])
                if loc._replace(query="").geturl() == redirect_uri:
                    break
                headers, html = client_http.call(headers["Location"], (200, 302, 303))
                continue
            form = Form()
            form.feed(html.decode())
            if "kc-form-login" in form.forms:
                headers, html = client_http.call(form.forms["kc-form-login"]["action"], (200, 302, 303),
                                                 form={"username": username, "password": password})
            elif "kc-totp-settings-form" in form.forms:
                tf = form.forms["kc-totp-settings-form"]
                enrolled = tf["inputs"]["totpSecret"]
                submit = {"totp": totp_code(enrolled), "totpSecret": enrolled, "userLabel": "be-peer-totp"}
                if "mode" in tf["inputs"]:
                    submit["mode"] = tf["inputs"]["mode"]
                headers, html = client_http.call(tf["action"], (200, 302, 303), form=submit)
            elif "kc-otp-login-form" in form.forms:
                of = form.forms["kc-otp-login-form"]
                headers, html = client_http.call(
                    of["action"], (200, 302, 303),
                    form=dict(of["inputs"]) | {"otp": totp_code(enrolled, time.time() + otp_offset)},
                )
            else:
                raise AssertionError(f"unexpected Keycloak form(s): {list(form.forms)}")
        code = parse.parse_qs(parse.urlsplit(headers["Location"]).query)["code"][0]
        form = {
            "client_id": client_id, "grant_type": "authorization_code",
            "redirect_uri": redirect_uri, "code": code, "code_verifier": verifier,
        }
        if client_id == "core-api-client":
            form["client_secret"] = api_secret
        return client_http.json(oidc + "/token", form=form), enrolled

    admin_tok = plain.json(
        kc_origin + "/realms/master/protocol/openid-connect/token",
        form={"client_id": "admin-cli", "grant_type": "password",
              "username": "fixture-admin", "password": admin_password},
    )["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}

    # 1. Obtain aal1 subject token & browser tokens; verify aal1 is rejected by real Backend DelegationClient
    browser_tokens, _ = login_oidc(browser, "core-browser", browser_cb, "openid")
    aal1_tokens, _ = login_oidc(browser, "core-api-client", api_cb, "openid core.execution.delegate")
    aal1_subject = aal1_tokens["access_token"]
    assert jwt_parts(aal1_subject)[1].get("acr") == "aal1"

    strategy_id, revision_id = 42, 99
    core_server = None
    core_client_http = None
    if core_source and core_image:
        core_client_http, core_server, _ = stack.core_services(core_source, origin_core, issuer, bridge)
        stack.admin(
            core_server,
            'operator.link!(user_id: 1701, issuer: ENV.fetch("CORE_OIDC_ISSUER"), subject: ENV.fetch("FIXTURE_SUBJECT"))',
            extra_env={"FIXTURE_SUBJECT": FIXTURE_SUBJECT},
        )
        seeded = json.loads(stack.runner(core_server, """
            owner = User.find(1701)
            registry = Core::Registry.new(owner)
            _, conn = registry.create!(name: "Peer Connection", kind: "connection", settings: {
              "protocol" => "https-json", "endpoint" => "https://provider.example.invalid/v1",
              "credential_ref" => "security:backend_provider_v1"
            })
            _, model = registry.create!(name: "Peer Model", kind: "model", dependency_id: conn.id, settings: {
              "model_code" => "peer-model"
            })
            _, profile = registry.create!(name: "Peer Profile", kind: "profile",
              settings: {},
              bindings: [{ "model_revision_id" => model.id, "role" => "primary", "priority" => 0 }])
            strategy, rev = registry.create!(name: "Peer Strategy", kind: "strategy", dependency_id: profile.id,
              settings: { "semantics_version" => 1, "timeout_seconds" => 20, "max_attempts" => 2 })
            registry.activate!(strategy.id, generation: 0, revision_id: rev.id)
            puts({ strategy_id: strategy.id, revision_id: rev.id }.to_json)
        """).splitlines()[-1])
        strategy_id = seeded["strategy_id"]
        revision_id = seeded["revision_id"]

    def delegate_req(subject_token, cert_stem, job_id, *, grant_out=None, expected_san=BACKEND_SPIFFE_URI):
        return {
            "action": "delegate",
            "issuer": issuer,
            "token_url": oidc + "/token",
            "jwks_url": oidc + "/certs",
            "client_id": "core-backend-execution",
            "expected_audience": "core-execution",
            "expected_scope": "core.registry.execute",
            "required_acr": "aal2",
            "subject_token": subject_token,
            "core_resource_id": strategy_id,
            "core_revision_id": revision_id,
            "core_job_id": job_id,
            "grant_out_file": str(grant_out) if grant_out else "",
            "transport": {
                "mode": "native_tls",
                "ca_file": str(auth_ca_crt),
                "cert_file": str(scratch / f"{cert_stem}.crt"),
                "key_file": str(scratch / f"{cert_stem}.key"),
                "required_spiffe_san": expected_san,
            },
        }

    low_acr = run_probe(probe_bin, scratch, delegate_req(aal1_subject, "be-kc-new", "job:peer-aal1"))
    check(
        not low_acr["ok"] and low_acr["error_kind"] == "insufficient_assurance",
        "Real booeluo-backend DelegationClient rejects password-only aal1 subject token",
    )

    # 2. Enroll TOTP and obtain verified aal2 human subject token
    u = plain.json(kc_origin + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}", headers=admin_headers)
    u["requiredActions"] = ["CONFIGURE_TOTP"]
    plain.call(kc_origin + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}", 204, method="PUT",
               headers=admin_headers, data=u)
    plain.call(kc_origin + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}/logout", 204, headers=admin_headers, data={})
    _, totp_sec = login_oidc(browser, "core-api-client", api_cb, "openid core.registry.read")
    aal2_tokens, _ = login_oidc(browser, "core-api-client", api_cb, "openid core.execution.delegate",
                                acr_values="aal2", otp_secret=totp_sec, otp_offset=30)
    aal2_subject = aal2_tokens["access_token"]
    assert jwt_parts(aal2_subject)[1].get("acr") == "aal2"

    # 3. Real Backend DelegationClient succeeds under BOTH old and new workload CAs during truststore overlap
    grant_file = scratch / "real-backend-grant.jwt"
    ok_old = run_probe(probe_bin, scratch, delegate_req(aal2_subject, "be-kc-old", "job:peer-old-ca"))
    ok_new = run_probe(probe_bin, scratch, delegate_req(aal2_subject, "be-kc-new", "job:peer-new-ca", grant_out=grant_file))
    check(
        ok_old["ok"] and ok_new["ok"]
        and ok_new["audience"] == "core-execution"
        and ok_new["client_id"] == "core-backend-execution"
        and ok_new["scope"] == "core.registry.execute"
        and ok_new["acr"] == "aal2"
        and ok_new["actor_sub"] == BACKEND_SPIFFE_URI
        and ok_new["core_resource_id"] == strategy_id
        and ok_new["core_revision_id"] == revision_id
        and ok_new["core_job_id"] == "job:peer-new-ca"
        and 1 <= ok_new["ttl_seconds"] <= 60
        and ok_old["jti"] != ok_new["jti"],
        "Real booeluo-backend DelegationClient obtains and verifies <=60s aal2 grants under both overlap CAs",
    )

    # 4. Wrong cert (wrong SPIFFE URI SAN and untrusted CA) + injected claims rejected
    wrong_san = run_probe(probe_bin, scratch, delegate_req(
        aal2_subject, "fe-kc", "job:peer-wrong-san", expected_san=OTHER_SPIFFE_URI,
    ))
    rogue_cert = run_probe(probe_bin, scratch, delegate_req(aal2_subject, "be-kc-rogue", "job:peer-rogue-ca"))
    backend_mtls = HTTP(kc_origin, tls_context(auth_ca_crt, scratch / "be-kc-new"))
    raw_form = {
        "grant_type": EXECUTION_GRANT_TYPE,
        "client_id": "core-backend-execution",
        "subject_token": aal2_subject,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "core_resource_id": str(strategy_id),
        "core_revision_id": str(revision_id),
        "core_job_id": "job:peer-inject",
    }
    for injected_key in ("sub", "actor", "requested_subject", "aud", "scope", "exp", "jti"):
        backend_mtls.json(oidc + "/token", 400, form=raw_form | {injected_key: "injected"})
    check(
        not wrong_san["ok"] and not rogue_cert["ok"],
        "Execution delegation rejects wrong SPIFFE SAN cert, untrusted CA cert, and injected claims",
    )

    # 5. Real Backend OIDCVerifier (aud=backend-api) rejects core-api, core-execution, and browser ID tokens
    grant_jwt = grant_file.read_text(encoding="utf-8").strip()
    for label, raw_tok, expected_kinds in (
        ("core-api", aal2_subject, {"wrong_audience"}),
        ("core-execution", grant_jwt, {"wrong_audience"}),
        ("browser-id", browser_tokens["id_token"], {"invalid_token", "wrong_audience"}),
    ):
        v_res = run_probe(probe_bin, scratch, {
            "action": "oidc-verify",
            "issuer": issuer,
            "jwks_url": oidc + "/certs",
            "expected_audience": "backend-api",
            "raw_token": raw_tok,
            "transport": {"mode": "native_tls", "ca_file": str(auth_ca_crt)},
        })
        assert not v_res["ok"] and v_res["error_kind"] in expected_kinds, f"{label}: {v_res}"
    check(True, "Real booeluo-backend OIDCVerifier rejects core-api, core-execution, and browser ID tokens")

    # 6. Real 3-service chain: Backend coreclient redeems real Keycloak grant at real Core, rejects replay,
    #    then Backend OpenBaoClient resolves the exact credential_ref returned by Core
    if core_source and core_image:
        redeem_payload = {
            "action": "core-redeem",
            "base_url": origin_core,
            "grant_token": grant_jwt,
            "transport": {
                "mode": "native_tls",
                "ca_file": str(scratch / "core-web-ca.crt"),
                "cert_file": str(scratch / "core-browser-peer.crt"),
                "key_file": str(scratch / "core-browser-peer.key"),
            },
        }
        redeem_ok = run_probe(probe_bin, scratch, redeem_payload)
        redeem_replay = run_probe(probe_bin, scratch, redeem_payload)
        assert redeem_ok["ok"] and re.fullmatch(r"sha256:[0-9a-f]{64}", redeem_ok["snapshot_id"])
        assert redeem_ok["credential_refs"] == ["security:backend_provider_v1"]
        assert not redeem_replay["ok"] and redeem_replay["error_kind"] == "grant_consumed"

        resolved_from_core_ref = run_probe(probe_bin, scratch, {
            "action": "openbao-resolve",
            "address": bao_info["url"],
            "cert_role": "backend-provider-reader",
            "kv_mount": "kv",
            "kv_prefix": "providers",
            "secret_key": "api_key",
            "credential_ref": redeem_ok["credential_refs"][0],
            "version": 2,
            "transport": {
                "mode": "native_tls",
                "ca_file": bao_info["ca_file"],
                "cert_file": bao_info["cert_file"],
                "key_file": bao_info["key_file"],
                "required_spiffe_san": BACKEND_SPIFFE_URI,
            },
        })
        check(
            resolved_from_core_ref["ok"]
            and resolved_from_core_ref["secret_sha256"] == bao_info["secret_v2_sha256"],
            "Real 3-service chain (Backend 8603d00 + Keycloak + Core f73a7716 + OpenBao) redeems once, blocks 409 replay, and resolves pinned provider secret",
        )

    # 7. Genuinely expired Keycloak-signed aal2 subject token rejected by real Keycloak SPI
    clients_list = plain.json(kc_origin + "/admin/realms/booeluo/clients?clientId=core-api-client", headers=admin_headers)
    api_cid = clients_list[0]["id"]
    api_client_doc = plain.json(kc_origin + f"/admin/realms/booeluo/clients/{api_cid}", headers=admin_headers)
    api_client_doc["attributes"]["access.token.lifespan"] = "2"
    plain.call(kc_origin + f"/admin/realms/booeluo/clients/{api_cid}", 204, method="PUT",
               headers=admin_headers, data=api_client_doc)
    short_tokens, _ = login_oidc(browser, "core-api-client", api_cb, "openid core.execution.delegate",
                                 acr_values="aal2", otp_secret=totp_sec, otp_offset=30)
    api_client_doc["attributes"]["access.token.lifespan"] = "300"
    plain.call(kc_origin + f"/admin/realms/booeluo/clients/{api_cid}", 204, method="PUT",
               headers=admin_headers, data=api_client_doc)
    time.sleep(3.5)
    expired_res = run_probe(probe_bin, scratch, delegate_req(short_tokens["access_token"], "be-kc-new", "job:peer-expired"))
    check(
        not expired_res["ok"] and expired_res["error_kind"] == "unauthorized",
        "Real Keycloak execution delegation rejects genuinely expired aal2 subject token",
    )

    # 8. Disabled user and logged-out user session immediately rejected while subject token is unexpired
    u_dis = plain.json(kc_origin + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}", headers=admin_headers)
    u_dis["enabled"] = False
    plain.call(kc_origin + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}", 204, method="PUT",
               headers=admin_headers, data=u_dis)
    disabled_res = run_probe(probe_bin, scratch, delegate_req(aal2_subject, "be-kc-new", "job:peer-disabled"))
    u_dis["enabled"] = True
    plain.call(kc_origin + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}", 204, method="PUT",
               headers=admin_headers, data=u_dis)
    # Re-enabled user with active session still works, then Admin logout immediately revokes delegation
    reenabled_res = run_probe(probe_bin, scratch, delegate_req(aal2_subject, "be-kc-new", "job:peer-reenabled"))
    plain.call(kc_origin + f"/admin/realms/booeluo/users/{FIXTURE_SUBJECT}/logout", 204, headers=admin_headers, data={})
    revoked_res = run_probe(probe_bin, scratch, delegate_req(aal2_subject, "be-kc-new", "job:peer-logged-out"))
    check(
        not disabled_res["ok"] and disabled_res["error_kind"] == "unauthorized"
        and reenabled_res["ok"]
        and not revoked_res["ok"] and revoked_res["error_kind"] == "unauthorized",
        "Real Keycloak execution delegation immediately rejects disabled user and logged-out session",
    )

    # 9. Retire wl_ca_old from Keycloak workload-truststore.p12 via pki.build_truststore and restart Keycloak
    wl_single = scratch / "wl-single-new.pem"
    shutil.copyfile(wl_ca_new.with_suffix(".crt"), wl_single)
    wl_single.chmod(0o600)
    pki.build_truststore(wl_single, auth / "workload-truststore.p12", ts_pw_file)
    stack.stop(idp)
    podman("start", idp)
    wait(lambda: browser.json(issuer + "/.well-known/openid-configuration"))
    fresh_browser = HTTP(kc_origin, tls_context(auth_ca_crt), cookies=True)
    _, rot_totp = login_oidc(fresh_browser, "core-api-client", api_cb, "openid core.registry.read",
                             username="rotate-user")
    fresh_aal2_tokens, _ = login_oidc(fresh_browser, "core-api-client", api_cb, "openid core.execution.delegate",
                                      username="rotate-user", acr_values="aal2", otp_secret=rot_totp, otp_offset=30)
    fresh_aal2 = fresh_aal2_tokens["access_token"]
    retire_old = run_probe(probe_bin, scratch, delegate_req(fresh_aal2, "be-kc-old", "job:peer-retired-old"))
    retire_new = run_probe(probe_bin, scratch, delegate_req(fresh_aal2, "be-kc-new", "job:peer-retired-new"))
    check(
        not retire_old["ok"] and retire_new["ok"],
        "Retiring old workload CA from Keycloak PKCS#12 truststore rejects old-CA Backend cert and accepts new-CA cert",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tmpdir", type=Path, required=True)
    parser.add_argument("--backend-source", type=Path, required=True)
    parser.add_argument("--keycloak-image", required=True)
    parser.add_argument("--core-source", type=Path)
    parser.add_argument("--core-image")
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if any(os.getenv(key) for key in ("CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST")):
        parser.error("unset remote container engine configuration")
    if os.geteuid() == 0 or podman("info", "--format", "{{.Host.Security.Rootless}}") != "true":
        parser.error("requires local Rootless Podman")
    if command("findmnt", "--target", str(args.tmpdir), "--noheadings", "--output", "FSTYPE") != "tmpfs":
        parser.error("fixture parent must already be on tmpfs")
    if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", args.keycloak_image):
        parser.error("exact local Keycloak image ID is required")
    backend_src = args.backend_source.resolve(strict=True)
    if command("git", "-C", str(backend_src), "rev-parse", "HEAD") != BACKEND_REVISION or command(
            "git", "-C", str(backend_src), "status", "--porcelain"):
        parser.error("Backend peer source must be a clean checkout at the pinned revision")
    core_src = None
    if args.core_source or args.core_image:
        if not (args.core_source and args.core_image):
            parser.error("pass both --core-source and --core-image together")
        core_src = args.core_source.resolve(strict=True)
        if command("git", "-C", str(core_src), "rev-parse", "HEAD") != CORE_REVISION or command(
                "git", "-C", str(core_src), "status", "--porcelain"):
            parser.error("Core fixture source must be a clean checkout at the pinned revision")
        if podman("image", "inspect", "--format", '{{index .Labels "org.opencontainers.image.revision"}}',
                  args.core_image) != CORE_REVISION:
            parser.error("Core image must be built and labeled at the pinned revision")

    with tempfile.TemporaryDirectory(prefix="security-backend-peer-", dir=args.tmpdir) as scratch_raw:
        scratch = Path(scratch_raw)
        probe_bin = build_backend_probe(scratch, backend_src)
        stack = CoreStack(scratch, args.keycloak_image, args.core_image)
        bao_info = None
        try:
            bao_info = openbao_peer_acceptance(stack, probe_bin)
            delegation_and_chain_acceptance(stack, probe_bin, bao_info, core_src, args.core_image)
        except Exception:
            for name in stack.containers:
                state = podman("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name)
                print(f"Fixture {name}: {state}", flush=True)
            raise
        finally:
            if bao_info:
                subprocess.run(["gpgconf", "--homedir", str(bao_info["gpg_home"]), "--kill", "gpg-agent"],
                               capture_output=True, check=False)
            stack.close()


if __name__ == "__main__":
    main()
