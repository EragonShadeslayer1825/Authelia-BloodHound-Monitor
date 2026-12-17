"""Export collected Authelia data into normalized JSON.

Example (real lab files):
    python -m app.export_normalized \
        --config lab/authelia/config/configuration.yml \
        --users-database lab/authelia/config/users_database.yml \
        --instance-id authelia-lab --source-version 4.39.28 \
        --output output/normalized.json
"""

import argparse
import sys
from pathlib import Path

from app.collectors.authelia_file_collector import (
    collect_authelia_data,
    write_normalized_json,
)

BASE_DIR = Path(__file__).resolve().parent.parent

# Development-only defaults (synthetic fixtures).
DEFAULT_CONFIG = BASE_DIR / "tests" / "fixtures" / "configuration.yml"
DEFAULT_USERS = BASE_DIR / "tests" / "fixtures" / "users_database.yml"
DEFAULT_OUTPUT = BASE_DIR / "output" / "normalized.json"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m app.export_normalized",
        description="Collect Authelia file config into normalized JSON.",
    )
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG,
                   help="Authelia configuration.yml (default: test fixture)")
    p.add_argument("--users-database", type=Path, default=DEFAULT_USERS,
                   help="Authelia users_database.yml (default: test fixture)")
    p.add_argument("--instance-id", default="authelia-lab",
                   help="Stable instance identifier (default: authelia-lab)")
    p.add_argument("--output", type=Path, default=DEFAULT_OUTPUT,
                   help="Output JSON path (default: output/normalized.json)")
    p.add_argument("--allowed-root", type=Path, default=None,
                   help="Both input files must resolve inside this directory "
                        "(default: directory containing --config)")
    p.add_argument("--source-version", default=None,
                   help="Authelia version, e.g. 4.39.28 (caller-supplied; "
                        "files do not contain it). Default: null")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    allowed_root = args.allowed_root or args.config.resolve().parent

    try:
        data = collect_authelia_data(
            configuration_path=args.config,
            users_database_path=args.users_database,
            instance_id=args.instance_id,
            allowed_root=allowed_root,
            source_version=args.source_version,
        )
        write_normalized_json(data, args.output)
    except (ValueError, OSError) as exc:
        print(f"Collection failed: {exc}", file=sys.stderr)
        return 1

    print("Collection successful!")
    print(f"Users: {len(data.users)}")
    print(f"Groups: {len(data.groups)}")
    print(f"Applications: {len(data.applications)}")
    print(f"Access Rules: {len(data.access_rules)}")
    print(f"OIDC Clients: {len(data.oidc_clients)}")
    print(f"Normalized JSON saved to: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
