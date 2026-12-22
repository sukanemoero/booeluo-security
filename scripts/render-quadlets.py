#!/usr/bin/env python3
"""Render the three Security Quadlets for review before operator installation."""
import argparse
from pathlib import Path
import re
import os
import stat

from securityctl import Failure, ROOT, protected_path, run
from pki import current_generation, tmpfs, validate, validated_state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="existing empty output directory")
    for service in ("auth", "db", "vault"):
        parser.add_argument(f"--{service}-runtime")
    parser.add_argument("--keycloak-image")
    parser.add_argument("--pki-mode", choices=("standalone", "external-file", "external-spiffe"))
    parser.add_argument("--ca-only", action="store_true", help="render just the standalone CA before enrollment")
    parser.add_argument("--managed-vault-tls", action="store_true",
                        help="use validated generations in the vault runtime directory")
    parser.add_argument("--vault-server-identity", default="127.0.0.1")
    parser.add_argument("--ca-image")
    parser.add_argument("--ca-state")
    parser.add_argument("--ca-password-dir")
    parser.add_argument("--ca-rotation-config")
    parser.add_argument("--spiffe-socket", type=Path)
    parser.add_argument("--spiffe-output", type=Path)
    args = parser.parse_args()
    if args.ca_only and args.pki_mode != "standalone":
        parser.error("--ca-only requires standalone mode")
    if not args.ca_only and not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", args.keycloak_image or ""):
        parser.error("pass the exact local optimized Keycloak image ID")

    try:
        if not args.output.is_dir() or args.output.is_symlink() or any(args.output.iterdir()):
            raise Failure("output must be an empty directory")
        values = {"REPO": str(ROOT)}
        managed_tls = False
        if not args.ca_only:
            values["KEYCLOAK_IMAGE_ID"] = args.keycloak_image
            for role in ("auth", "db", "vault"):
                value = getattr(args, f"{role}_runtime")
                if not value:
                    raise Failure(f"--{role}-runtime is required")
                path = protected_path(value, directory=True)
                if run("findmnt", "--target", str(path), "--noheadings", "--output", "FSTYPE").strip() != b"tmpfs":
                    raise Failure("TLS material and the identity fixture database must reside on tmpfs")
                values[role.upper() + "_RUNTIME"] = str(path)
            paths = [Path(values[key]) for key in ("AUTH_RUNTIME", "DB_RUNTIME", "VAULT_RUNTIME")]
            if any(left == right or left in right.parents
                   for left in paths for right in paths if left is not right):
                raise Failure("use separate runtime directories")
            if any(not re.fullmatch(r"[a-zA-Z0-9/_.:-]+", value) for value in values.values()):
                raise Failure("Quadlet paths and image IDs must use plain path characters")
            managed_tls = bool(args.pki_mode) or args.managed_vault_tls
            if managed_tls:
                vault = Path(values["VAULT_RUNTIME"])
                validate(current_generation(vault), "server", args.vault_server_identity)
                protected_path(vault / "bao-pki.hcl")
                protected_path(vault / "transport-ca.crt")
        if args.pki_mode == "standalone":
            if not (args.ca_state and args.ca_password_dir):
                raise Failure("standalone requires CA state, password directory and validated vault TLS")
            if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", args.ca_image or ""):
                raise Failure("standalone requires the exact local hardened CA image ID")
            state = validated_state(args.ca_state)
            passwords = tmpfs(args.ca_password_dir, True)
            tmpfs(passwords / "password", False)
            if any(not re.fullmatch(r"[a-zA-Z0-9/_.:-]+", str(path)) for path in (state, passwords)):
                raise Failure("CA paths must use plain path characters")
            values.update(STEP_CA_IMAGE=args.ca_image, CA_STATE=str(state), CA_PASSWORD_DIR=str(passwords))
        elif args.ca_image or args.ca_state or args.ca_password_dir or args.ca_rotation_config:
            raise Failure("external modes never render or start the local CA")
        if args.ca_only and args.ca_rotation_config:
            raise Failure("render the rotation timer after issuing the first certificates")
        if args.ca_rotation_config:
            rotation = protected_path(args.ca_rotation_config)
            if not re.fullmatch(r"[a-zA-Z0-9/_.:-]+", str(rotation)):
                raise Failure("rotation configuration path must use plain path characters")
            values["CA_ROTATION"] = str(rotation)
        if args.pki_mode == "external-spiffe":
            if not args.spiffe_socket or not args.spiffe_output:
                raise Failure("SPIFFE requires an Agent socket, a tmpfs output and separate vault server TLS")
            socket_path = args.spiffe_socket
            socket_dir = protected_path(socket_path.parent, directory=True)
            info = socket_path.lstat()
            if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid()
                    or not os.access(socket_path, os.W_OK)):
                raise Failure("SPIFFE socket must be an accessible socket owned by the deployment user")
            output = tmpfs(args.spiffe_output, True)
            if output == socket_dir or output in socket_dir.parents or socket_dir in output.parents:
                raise Failure("SPIFFE output must be separate from the Agent socket")
            helper = args.output.absolute() / "security-spiffe-helper.conf"
            values.update(SPIFFE_SOCKET_DIR=str(socket_dir), SPIFFE_SOCKET_FILE=socket_path.name,
                          SPIFFE_CONFIG=str(helper), SPIFFE_OUTPUT=str(output),
                          SPIFFE_IMAGE=(ROOT / "deploy/pki/spiffe-helper.image").read_text().strip())
            if any(not re.fullmatch(r"[a-zA-Z0-9/_.:-]+", values[key])
                   for key in ("SPIFFE_SOCKET_DIR", "SPIFFE_SOCKET_FILE", "SPIFFE_CONFIG", "SPIFFE_OUTPUT")):
                raise Failure("SPIFFE paths must use plain path characters")
            conf = (ROOT / "deploy/pki/spiffe-helper.conf.in").read_text()
            helper.write_text(conf.replace("@SPIFFE_SOCKET_FILE@", socket_path.name))
        elif args.spiffe_socket or args.spiffe_output:
            raise Failure("Agent socket options require external-spiffe mode")
        for template in sorted((ROOT / "deploy/quadlet").iterdir()):
            if args.ca_only and template.name not in {"security-step-ca.container.in", "security-ca.network"}:
                continue
            if template.name in {"security-step-ca.container.in", "security-ca.network"} and args.pki_mode != "standalone":
                continue
            if template.name == "security-spiffe.container.in" and args.pki_mode != "external-spiffe":
                continue
            if template.name.startswith("security-ca-rotation.") and not args.ca_rotation_config:
                continue
            result = re.sub(r"@([A-Z_]+)@", lambda match: values[match.group(1)], template.read_text())
            if template.name == "security-openbao.container.in" and managed_tls:
                result = result.replace("Exec=server -config=/run/security/bao.hcl",
                                        "Exec=server -config=/run/security/bao-pki.hcl")
            with (args.output / template.name.removesuffix(".in")).open("x", encoding="utf-8") as output:
                output.write(result)
    except (Failure, KeyError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
