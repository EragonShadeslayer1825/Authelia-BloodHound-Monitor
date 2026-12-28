"""Run the saved queries and save what they find.

    python -m app.run_queries
"""
import argparse
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.bloodhound.client import BloodHoundClient, load_env
from app.findings.store import (QueryRun, open_database, record_failure, record_success,
                                result_rows, set_metric)
from app.cypher_guard import check_read_only
from app.log import event
from app.notifications.slack import send_pending
from app.queries import all_queries, as_dict, import_yaml

# If this finds nothing, the graph is missing and no finding may be resolved.
HAS_DATA = "MATCH (n:Authelia_User) RETURN n LIMIT 1"


def describe(result: dict) -> list[str]:
    """Turn a graph answer into readable 'a -> b' lines."""
    return sorted({summary for summary, _ in result_rows(result)})


STATS: dict = {}


def due(session: Session, q: dict) -> bool:
    every = q.get("interval_minutes") or 0
    if not every:
        return True
    last = session.scalar(select(func.max(QueryRun.ran_at))
                          .where(QueryRun.query_id == q["id"]))
    if last is None:
        return True
    last = last if last.tzinfo else last.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - last).total_seconds() >= every * 60


def run(client, session: Session, queries: list[dict]) -> int:
    """Run every query; return the number that failed."""
    if not client.cypher(HAS_DATA)["nodes"]:
        raise RuntimeError("no Authelia data in BloodHound; findings left unchanged")
    failed = 0
    STATS.update(query_seconds=0.0)
    for q in queries:
        if not due(session, q):
            continue
        started = time.monotonic()
        event("query_start", query=q["id"])
        print(f"\n[{q['severity'].upper()}] {q['name']}")
        try:
            check_read_only(q["cypher"])
            result = client.cypher(q["cypher"])
            STATS["query_seconds"] += round(time.monotonic() - started, 3)
        except (RuntimeError, requests.RequestException, ValueError) as exc:
            print(f"  ERROR: {exc}")
            record_failure(session, q, str(exc))
            event("query_failed", 40, query=q["id"], error=type(exc).__name__)
            failed += 1
            continue
        limit = q.get("result_limit", 500)
        complete = len(result_rows(result)) <= limit
        if not complete:
            print(f"  WARNING: more than {limit} rows; extra rows ignored, nothing resolved")
            key = "edges" if result["edges"] else "nodes"
            result = {**result, key: (result[key][:limit] if key == "edges"
                                      else dict(list(result[key].items())[:limit]))}
        changes = record_success(session, q, result, complete)
        event("query_done", query=q["id"], **{k: len(v) for k, v in changes.items()})
        for kind, items in changes.items():
            for item in sorted(items):
                print(f"  {kind.upper()}: {item}")
        print(f"  {len(describe(result))} current")
    return failed


def saved_queries(session: Session, seed: Path) -> list[dict]:
    """Enabled queries from the database; an empty table is filled from YAML."""
    if not all_queries(session):
        import_yaml(session, seed.read_text(encoding="utf-8"))
    return [as_dict(q) for q in all_queries(session) if q.enabled]


def main(argv: list[str] | None = None) -> int:
    load_env()
    p = argparse.ArgumentParser(prog="python -m app.run_queries")
    p.add_argument("--queries", type=Path, default=Path("queries/default.yml"))
    p.add_argument("--url", default=os.environ.get("BLOODHOUND_URL", "http://localhost:8080"))
    args = p.parse_args(argv)
    try:
        client = BloodHoundClient.from_env(args.url, "QUERY")
        with Session(open_database()) as session:
            failed = run(client, session, saved_queries(session, args.queries))
            set_metric(session, "query_duration_seconds",
                       round(STATS.get("query_seconds", 0), 3))
            send_pending(session, os.environ.get("SLACK_WEBHOOK_URL"),
                         os.environ.get("BLOODHOUND_PUBLIC_URL", args.url))
            return 2 if failed else 0  # 2: some queries failed
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, yaml.YAMLError,
            requests.RequestException, SQLAlchemyError) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
