"""Run the saved queries and save what they find.

    python -m app.run_queries
"""
import argparse
import os
import sys
from pathlib import Path

import requests
import yaml
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.bloodhound.client import BloodHoundClient, load_env
from app.findings.store import open_database, record_failure, record_success, result_rows
from app.notifications.slack import send_pending

# If this finds nothing, the graph is missing and no finding may be resolved.
HAS_DATA = "MATCH (n:Authelia_User) RETURN n LIMIT 1"


def describe(result: dict) -> list[str]:
    """Turn a graph answer into readable 'a -> b' lines."""
    return sorted({summary for summary, _ in result_rows(result)})


def run(client, session: Session, queries: list[dict]) -> int:
    """Run every query; return the number that failed."""
    if not client.cypher(HAS_DATA)["nodes"]:
        raise RuntimeError("no Authelia data in BloodHound; findings left unchanged")
    failed = 0
    for q in queries:
        print(f"\n[{q['severity'].upper()}] {q['name']}")
        try:
            result = client.cypher(q["cypher"])
        except (RuntimeError, requests.RequestException, ValueError) as exc:
            print(f"  ERROR: {exc}")
            record_failure(session, q, str(exc))
            failed += 1
            continue
        changes = record_success(session, q, result)
        for kind, items in changes.items():
            for item in sorted(items):
                print(f"  {kind.upper()}: {item}")
        print(f"  {len(describe(result))} current")
    return failed


def load_queries(path: Path) -> list[dict]:
    queries = yaml.safe_load(path.read_text(encoding="utf-8"))["queries"]
    for q in queries:
        missing = {"id", "name", "severity", "cypher"} - set(q)
        if missing:
            raise ValueError(f"query is missing {sorted(missing)}")
    if len({q["id"] for q in queries}) != len(queries):
        raise ValueError("query ids must be unique")
    return queries


def main(argv: list[str] | None = None) -> int:
    load_env()
    p = argparse.ArgumentParser(prog="python -m app.run_queries")
    p.add_argument("--queries", type=Path, default=Path("queries/default.yml"))
    p.add_argument("--url", default=os.environ.get("BLOODHOUND_URL", "http://localhost:8080"))
    args = p.parse_args(argv)
    try:
        queries = load_queries(args.queries)
        client = BloodHoundClient.from_env(args.url)
        with Session(open_database()) as session:
            failed = run(client, session, queries)
            send_pending(session, os.environ.get("SLACK_WEBHOOK_URL"), args.url)
            return 1 if failed else 0
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, yaml.YAMLError,
            requests.RequestException, SQLAlchemyError) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
