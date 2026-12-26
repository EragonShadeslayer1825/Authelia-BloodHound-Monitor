"""Collect -> map -> validate -> upload to BloodHound CE, in one command.

    python -m app.upload_graph             (upload)
    python -m app.upload_graph --dry-run   (only write output/opengraph.json)
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import requests

from app.collectors.authelia_file_collector import collect_authelia_data
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph


def load_env(path: Path = Path(".env")) -> None:
    """Read KEY=value lines, tolerating spaces around '='."""
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            key, sep, value = line.partition("=")
            if sep and not key.strip().startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def signed(method: str, base: str, uri: str, body: bytes = b"") -> requests.Response:
    """BloodHound HMAC signing: method+URI, then date to the hour, then body."""
    token_id = os.environ["BLOODHOUND_TOKEN_ID"]
    key = os.environ["BLOODHOUND_TOKEN_KEY"].encode()
    now = datetime.now().astimezone().isoformat()
    for part in (f"{method}{uri}".encode(), now[:13].encode(), body):
        key = hmac.new(key, part, hashlib.sha256).digest()
    headers = {"Authorization": f"bhesignature {token_id}", "RequestDate": now,
               "Signature": base64.b64encode(key).decode(),
               "Content-Type": "application/json"}
    return requests.request(method, base + uri, headers=headers, data=body,
                            timeout=60)


def signed_post(base: str, uri: str, body: bytes = b"") -> requests.Response:
    r = signed("POST", base, uri, body)
    if not r.ok:
        raise RuntimeError(f"POST {uri} failed: {r.status_code} {r.text[:300]}")
    return r


def set_red_icon(base: str) -> None:
    """Disabled users still in a group show as red dots."""
    kind, uri = "Authelia_StaleUser", "/api/v2/custom-nodes"
    icon = {"type": "font-awesome", "name": "user-slash", "color": "#E53935"}
    body = {"custom_types": {kind: {"icon": icon}}}
    r = signed("POST", base, uri, json.dumps(body).encode())
    if r.status_code == 409:  # already registered: update it
        r = signed("PUT", base, f"{uri}/{kind}",
                   json.dumps({"config": {"icon": icon}}).encode())
    if not r.ok:
        print(f"WARNING: could not set red icon: {r.status_code} {r.text[:200]}")


def upload(base: str, payload: dict) -> int:
    job = signed_post(base, "/api/v2/file-upload/start").json()["data"]["id"]
    signed_post(base, f"/api/v2/file-upload/{job}", json.dumps(payload).encode())
    signed_post(base, f"/api/v2/file-upload/{job}/end")
    return job


def main(argv: list[str] | None = None) -> int:
    cfg = Path("lab/authelia/config")
    p = argparse.ArgumentParser(prog="python -m app.upload_graph")
    p.add_argument("--config", type=Path, default=cfg / "configuration.yml")
    p.add_argument("--users-database", type=Path, default=cfg / "users_database.yml")
    p.add_argument("--instance-id", default="authelia-lab")
    p.add_argument("--url", default="http://localhost:8080")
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
            load_env()
            set_red_icon(args.url)
            job = upload(args.url, payload)
            print(f"Sent as upload job {job}. Check its status in BloodHound.")
    except KeyError as exc:
        print(f"Failed: missing setting or field {exc}", file=sys.stderr)
        return 1
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
