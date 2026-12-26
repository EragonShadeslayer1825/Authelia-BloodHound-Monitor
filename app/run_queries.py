"""Run the saved queries and print what they find.

    python -m app.run_queries
"""
import argparse
import sys
from pathlib import Path

import requests
import yaml

from app.bloodhound.client import BloodHoundClient


def describe(result: dict) -> list[str]:
    """Turn a graph answer into readable 'a -> b' lines."""
    nodes = result["nodes"]

    def label(key) -> str:
        return nodes.get(str(key), {}).get("label", str(key))

    lines = [f"{label(e['source'])} -> {label(e['target'])}"
             for e in result["edges"]]
    return sorted(set(lines or [label(k) for k in nodes]))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.run_queries")
    p.add_argument("--queries", type=Path, default=Path("queries/default.yml"))
    p.add_argument("--url", default="http://localhost:8080")
    args = p.parse_args(argv)
    try:
        queries = yaml.safe_load(args.queries.read_text(encoding="utf-8"))["queries"]
        client = BloodHoundClient.from_env(args.url)
    except (OSError, KeyError, TypeError, RuntimeError, yaml.YAMLError) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1
    failed = 0
    for q in queries:
        print(f"\n[{q['severity'].upper()}] {q['name']}")
        try:
            found = describe(client.cypher(q["cypher"]))
        except (RuntimeError, requests.RequestException) as exc:
            print(f"  ERROR: {exc}")
            failed += 1
            continue
        for line in found:
            print(f"  {line}")
        print(f"  Fix: {q['remediation']}" if found else "  Nothing found.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
