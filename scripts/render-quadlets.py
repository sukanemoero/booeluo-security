#!/usr/bin/env python3
"""Render Security Quadlets for review and optional installation."""
import argparse
import os
from pathlib import Path
import re
import stat

from securityctl import Failure, ROOT, protected_path, run, validate_ca_bundle, validate_instance
from pki import current_generation, tmpfs, validate, validated_state


def valid_alias(raw, label):
    if not isinstance(raw, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", raw):
        raise Failure(f"invalid {label} network alias")
    return raw


def valid_port(raw, label):
    if not re.fullmatch(r"[1-9][0-9]{3,4}", str(raw)):
        raise Failure(f"invalid {label} port")
    value = int(raw)
    if not 1024 <= value <= 65535:
        raise Failure(f"{label} port must be between 1024 and 65535")
    return str(value)


def validate_platform_network(name):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name) or name in {
            "host", "none", "bridge", "podman", "pasta", "slirp4netns"} or name.endswith(".network"):
        raise Failure("platform network must name an internal Podman network")
    policy = run("podman", "network", "inspect", "--format",
                 '{{.Internal}}:{{index .Labels "io.booeluo.security.instance"}}', name).decode().strip()
    if policy != "true:":
        raise Failure("platform network must be an existing internal network separate from Security instances")
    return f"Network={name}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="existing empty output directory")
    parser.add_argument("--instance", default="security", help="instance prefix (default: security)")
    for service in ("auth", "db", "vault"):
        parser.add_argument(f"--{service}-runtime")
    parser.add_argument("--keycloak-image")
    parser.add_argument("--openbao-image",
                        help="optional digest-pinned OpenBao image override")
    parser.add_argument("--db-image",
                        help="optional digest-pinned Identity PostgreSQL image override")
    parser.add_argument("--vault-port", default="18200")
    parser.add_argument("--keycloak-port", default="18443")
    parser.add_argument("--ca-port", default="19000")
    parser.add_argument("--vault-storage",
                        help="persistent host directory for OpenBao Raft (defaults to named Quadlet volume)")
    parser.add_argument("--db-storage", choices=("persistent", "tmpfs"), default="persistent",
                        help="managed PostgreSQL storage backend (default: persistent named volume)")
    parser.add_argument("--external-db", action="store_true",
                        help="connect Keycloak to an external PostgreSQL server instead of rendering security-db")
    parser.add_argument("--require-tmpfs-runtime", action="store_true",
                        help="require --auth-runtime/--db-runtime/--vault-runtime to reside on tmpfs")
    parser.add_argument("--platform-network",
                        help="optional existing internal Podman network shared with Core/Backend")
    parser.add_argument("--keycloak-alias", default="security-keycloak",
                        help="DNS alias for Keycloak when --platform-network is configured")
    parser.add_argument("--vault-alias", default="security-openbao",
                        help="DNS alias for OpenBao when --platform-network is configured")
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
    pinned_ref_re = re.compile(r"^(?:(?:sha256:)?[0-9a-f]{64}|[a-zA-Z0-9._:/-]+@sha256:[0-9a-f]{64})$")
    if args.openbao_image and not pinned_ref_re.fullmatch(args.openbao_image):
        parser.error("--openbao-image must be an immutable digest-pinned reference or image ID")
    if args.db_image and not pinned_ref_re.fullmatch(args.db_image):
        parser.error("--db-image must be an immutable digest-pinned reference or image ID")

    try:
        instance = validate_instance(args.instance)
        if not args.output.is_dir() or args.output.is_symlink() or any(args.output.iterdir()):
            raise Failure("output must be an empty directory")
        vault_port = valid_port(args.vault_port, "OpenBao")
        keycloak_port = valid_port(args.keycloak_port, "Keycloak")
        ca_port = valid_port(args.ca_port, "CA")
        if len({vault_port, keycloak_port, ca_port}) != 3:
            raise Failure("OpenBao, Keycloak, and CA ports must be distinct")
        platform_line = validate_platform_network(args.platform_network) if args.platform_network else ""
        keycloak_alias = valid_alias(args.keycloak_alias, "Keycloak")
        vault_alias = valid_alias(args.vault_alias, "OpenBao")
        if platform_line and keycloak_alias == vault_alias:
            raise Failure("Keycloak and OpenBao platform network aliases must be distinct")
        values = {
            "REPO": str(ROOT),
            "INSTANCE": instance,
            "VAULT_PORT": vault_port,
            "KEYCLOAK_PORT": keycloak_port,
            "CA_PORT": ca_port,
        }
        use_volume = True
        if args.vault_storage:
            storage_path = protected_path(args.vault_storage, directory=True)
            if storage_path == ROOT or ROOT in storage_path.parents:
                raise Failure("OpenBao storage must be outside the Git working tree")
            if not re.fullmatch(r"[a-zA-Z0-9/_.:-]+", str(storage_path)):
                raise Failure("OpenBao storage path must use plain path characters")
            values["VAULT_STORAGE_MOUNT"] = f"{storage_path}:/bao/state:rw,Z"
            use_volume = False
        else:
            values["VAULT_STORAGE_MOUNT"] = f"{instance}-openbao-state.volume:/bao/state:rw"

        managed_tls = False
        use_db_volume = (not args.external_db) and (args.db_storage == "persistent")
        if not args.ca_only:
            values["KEYCLOAK_IMAGE_ID"] = args.keycloak_image
            required_roles = ("auth", "vault") if args.external_db else ("auth", "db", "vault")
            for role in required_roles:
                value = getattr(args, f"{role}_runtime")
                if not value:
                    raise Failure(f"--{role}-runtime is required")
                path = protected_path(value, directory=True)
                if path == ROOT or ROOT in path.parents:
                    raise Failure(f"--{role}-runtime must be outside the Git working tree")
                if args.require_tmpfs_runtime:
                    if run("findmnt", "--target", str(path), "--noheadings", "--output", "FSTYPE").strip() != b"tmpfs":
                        raise Failure("TLS material and runtime directories must reside on tmpfs when --require-tmpfs-runtime is set")
                values[role.upper() + "_RUNTIME"] = str(path)
            if not args.external_db:
                if use_db_volume:
                    values["DB_DATA_MOUNT"] = f"{instance}-db-data.volume:/var/lib/postgresql/data:rw,U"
                else:
                    values["DB_DATA_MOUNT"] = f"{values['DB_RUNTIME']}/data:/var/lib/postgresql/data:rw,Z"
            runtime_keys = [role.upper() + "_RUNTIME" for role in required_roles]
            paths = [Path(values[key]) for key in runtime_keys]
            if any(left == right or left in right.parents
                   for left in paths for right in paths if left is not right):
                raise Failure("use separate runtime directories")
            if any(value and not re.fullmatch(r"[a-zA-Z0-9/_.:,=-]+", value) for value in values.values()):
                raise Failure("Quadlet paths and image IDs must use plain path characters")
            managed_tls = bool(args.pki_mode) or args.managed_vault_tls
            if managed_tls:
                vault = Path(values["VAULT_RUNTIME"])
                validate(current_generation(vault), "server", args.vault_server_identity)
                protected_path(vault / "bao-pki.hcl")
                validate_ca_bundle(protected_path(vault / "transport-ca.crt").read_text(encoding="utf-8"))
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
            helper = args.output.absolute() / f"{instance}-spiffe-helper.conf"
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
        platform_aliases = {
            "security-keycloak.container.in": keycloak_alias,
            "security-openbao.container.in": vault_alias,
        }
        for template in sorted((ROOT / "deploy/quadlet").iterdir()):
            if args.ca_only and template.name not in {"security-step-ca.container.in", "security-ca.network"}:
                continue
            if template.name in {"security-step-ca.container.in", "security-ca.network"} and args.pki_mode != "standalone":
                continue
            if template.name == "security-spiffe.container.in" and args.pki_mode != "external-spiffe":
                continue
            if template.name.startswith("security-ca-rotation.") and not args.ca_rotation_config:
                continue
            if template.name == "security-openbao-state.volume" and not use_volume:
                continue
            if template.name == "security-db.container.in" and args.external_db:
                continue
            if template.name == "security-db-data.volume" and not use_db_volume:
                continue
            content = template.read_text()
            if args.external_db:
                content = content.replace("#@DB_DEPENDS@\n", "")
            else:
                content = content.replace(
                    "#@DB_DEPENDS@",
                    f"Requires={instance}-db.service\nAfter={instance}-db.service",
                )
            if platform_line:
                content = content.replace("#@PLATFORM_NETWORK@", platform_line)
                if alias := platform_aliases.get(template.name):
                    # Podman 4.9 supports the CLI flag but not the NetworkAlias Quadlet key.
                    content = content.replace("PodmanArgs=", f"PodmanArgs=--network-alias={alias} ", 1)
            else:
                content = content.replace("#@PLATFORM_NETWORK@\n", "")
            result = re.sub(r"@([A-Z_]+)@", lambda match: values[match.group(1)], content)
            if template.name == "security-openbao.container.in" and args.openbao_image:
                result = re.sub(r"^Image=.*$", f"Image={args.openbao_image}", result, count=1, flags=re.M)
            if template.name == "security-db.container.in" and args.db_image:
                result = re.sub(r"^Image=.*$", f"Image={args.db_image}", result, count=1, flags=re.M)
            if template.name == "security-openbao.container.in" and managed_tls:
                result = result.replace("Exec=server -config=/run/security/bao.hcl",
                                        "Exec=server -config=/run/security/bao-pki.hcl")
            out_name = template.name.removesuffix(".in")
            if out_name.startswith("security-"):
                out_name = f"{instance}-" + out_name.removeprefix("security-")
            with (args.output / out_name).open("x", encoding="utf-8") as output:
                output.write(result + ("\n" if not result.endswith("\n") else ""))
    except (Failure, KeyError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
