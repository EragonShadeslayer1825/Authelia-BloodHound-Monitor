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

import requests

from app.bloodhound.client import BloodHoundClient, load_env
from app.collectors.authelia_api_collector import collect_api
from app.collectors.authelia_file_collector import collect_authelia_data
from app.log import event
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph


STATS: dict = {}  # filled per run; read by the worker


def main(argv: list[str] | None = None) -> int:
    load_env()
    STATS.clear()
    cfg = Path(os.environ.get("AUTHELIA_CONFIG_DIR", "lab/authelia/config"))
    p = argparse.ArgumentParser(prog="python -m app.upload_graph")
    p.add_argument("--config", type=Path, default=Path(
        os.environ.get("AUTHELIA_CONFIGURATION_PATH") or cfg / "configuration.yml"))
    p.add_argument("--users-database", type=Path, default=Path(
        os.environ.get("AUTHELIA_USERS_PATH") or cfg / "users_database.yml"))
    p.add_argument("--instance-id", default=os.environ.get("AUTHELIA_INSTANCE_ID", "authelia-lab"))
    p.add_argument("--url", default=os.environ.get("BLOODHOUND_URL", "http://localhost:8080"))
    p.add_argument("--output", type=Path, default=Path("output/opengraph.json"))
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    try:
        event("collection_start")
        base = os.environ.get("AUTHELIA_BASE_URL")
        if os.environ.get("AUTHELIA_MODE") == "api" and base:
            api = collect_api(base)
            event("authelia_api", healthy=api["healthy"], scopes=len(api["oidc_scopes"]))
        extra = os.environ.get("AUTHELIA_EXTRA_CONFIGS", "")
        configs = [args.config] + [args.config.parent / n.strip()
                                   for n in extra.split(",") if n.strip()]
        data = collect_authelia_data(configs, args.users_database,
                                     args.instance_id,
                                     allowed_root=args.config.resolve().parent)
        STATS["collected"] = True
        event("collection_end", users=len(data.users), rules=len(data.access_rules))
        sensitive = {d.strip() for d in os.environ.get("SENSITIVE_APPS", "").split(",")
                     if d.strip()}
        payload, warnings = map_to_opengraph(data, sensitive)
        validate_opengraph(payload)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        graph = payload["graph"]
        print(f"Graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges "
              f"-> {args.output}")
        STATS.update(nodes=len(graph["nodes"]), edges=len(graph["edges"]))
        event("graph_generated", nodes=STATS["nodes"], edges=STATS["edges"],
              warnings=len(warnings))
        for w in warnings:
            print("WARNING:", w)
        if not args.dry_run:
            client = BloodHoundClient.from_env(args.url)
            client.set_icon("Authelia_StaleUser", "user-slash", "#E53935")
            if os.environ.get("BLOODHOUND_REPLACE", "true").lower() != "false":
                try:
                    client.clear_source(payload["metadata"]["source_kind"])
                except (RuntimeError, ValueError, requests.RequestException) as exc:
                    print(f"WARNING: old data not removed: {exc}")
                    event("clear_failed", 30, error=type(exc).__name__)
            event("upload_start")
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
    except (ValueError, OSError, RuntimeError, requests.RequestException) as exc:
        event("upload_failed", 40, error=type(exc).__name__)
        print(f"Failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
