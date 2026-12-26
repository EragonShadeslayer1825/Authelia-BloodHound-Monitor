"""Upload the graph, run the queries and send alerts, on a timer.

    python -m app.worker [--minutes 30]
"""
import argparse
import sys
import time

from app import run_queries, upload_graph

INGEST_WAIT_SECONDS = 90  # BloodHound ingests uploads in the background


def cycle(sleep=time.sleep) -> None:
    """One round. A failure is reported and never stops the worker."""
    try:
        if upload_graph.main([]):
            return  # no fresh graph: leave findings as they are
        sleep(INGEST_WAIT_SECONDS)
        run_queries.main([])
    except Exception as exc:  # keep the worker alive
        print(f"Cycle failed: {type(exc).__name__}: {exc}", file=sys.stderr)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m app.worker")
    p.add_argument("--minutes", type=float, default=30)
    args = p.parse_args(argv)
    while True:
        cycle()
        print(f"\nNext run in {args.minutes:g} minutes. Ctrl+C to stop.", flush=True)
        time.sleep(args.minutes * 60)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
