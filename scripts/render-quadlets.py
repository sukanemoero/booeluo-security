#!/usr/bin/env python3
"""Render the three Security Quadlets for review before operator installation."""
import argparse
from pathlib import Path
import re

from securityctl import Failure, ROOT, protected_path, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="existing empty output directory")
    for service in ("auth", "db", "vault"):
        parser.add_argument(f"--{service}-runtime", required=True)
    parser.add_argument("--keycloak-image", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", args.keycloak_image):
        parser.error("pass the exact local optimized Keycloak image ID")

    try:
        if not args.output.is_dir() or args.output.is_symlink() or any(args.output.iterdir()):
            raise Failure("output must be an empty directory")
        values = {"REPO": str(ROOT), "KEYCLOAK_IMAGE_ID": args.keycloak_image}
        for role in ("auth", "db", "vault"):
            path = protected_path(getattr(args, f"{role}_runtime"), directory=True)
            if run("findmnt", "--target", str(path), "--noheadings", "--output", "FSTYPE").strip() != b"tmpfs":
                raise Failure("TLS material and the identity fixture database must reside on tmpfs")
            values[role.upper() + "_RUNTIME"] = str(path)
        paths = [Path(values[key]) for key in ("AUTH_RUNTIME", "DB_RUNTIME", "VAULT_RUNTIME")]
        if any(left == right or left in right.parents
               for left in paths for right in paths if left is not right):
            raise Failure("use separate runtime directories")
        if any(not re.fullmatch(r"[a-zA-Z0-9/_.:-]+", value) for value in values.values()):
            raise Failure("Quadlet paths and image IDs must use plain path characters")
        for template in sorted((ROOT / "deploy/quadlet").iterdir()):
            result = re.sub(r"@([A-Z_]+)@", lambda match: values[match.group(1)], template.read_text())
            with (args.output / template.name.removesuffix(".in")).open("x", encoding="utf-8") as output:
                output.write(result)
    except (Failure, KeyError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
