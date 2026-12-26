"""Collect -> map -> validate -> upload to BloodHound CE, in one command.

    python -m app.upload_graph             (upload)
    python -m app.upload_graph --dry-run   (only write output/opengraph.json)
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

from app.bloodhound.client import BloodHoundClient, load_env
from app.collectors.authelia_file_collector import collect_authelia_data
from app.log import event
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph


def main(argv: list[str] | None = None) -> int:
    load_env()
    cfg = Path(os.environ.get("AUTHELIA_CONFIG_DIR", "lab/authelia/config"))
    p = argparse.ArgumentParser(prog="python -m app.upload_graph")
    p.add_argument("--config", type=Path, default=cfg / "configuration.yml")
    p.add_argument("--users-database", type=Path, default=cfg / "users_database.yml")
    p.add_argument("--instance-id", default=os.environ.get("AUTHELIA_INSTANCE_ID", "authelia-lab"))
    p.add_argument("--url", default=os.environ.get("BLOODHOUND_URL", "http://localhost:8080"))
    p.add_argument("--output", type=Path, default=Path("output/opengraph.json"))
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    try:
        data = collect_authelia_data(args.config, args.users_database,
                                     args.instance_id,
                                     allowed_root=args.config.resolve().parent)
        payload, warnings = map_to_opengraph(data)
        validate_opengraph(payload)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        graph = payload["graph"]
        print(f"Graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges "
              f"-> {args.output}")
        for w in warnings:
            print("WARNING:", w)
        if not args.dry_run:
            client = BloodHoundClient.from_env(args.url)
            client.set_icon("Authelia_StaleUser", "user-slash", "#E53935")
            job = client.upload(payload)
            print(f"Sent as upload job {job}. Waiting for BloodHound to finish.")
            limit = int(os.environ.get("INGEST_TIMEOUT") or 600)
            if client.wait_for_ingest(job, limit):
                event("ingest_complete", job=job)
            else:
                event("ingest_status_unknown", 30, job=job)
                time.sleep(90)  # the old fixed wait, as a fallback
    except KeyError as exc:
        print(f"Failed: missing setting or field {exc}", file=sys.stderr)
        return 1
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
