"""Upload the graph, run the queries and send alerts, on a timer.

    python -m app.worker [--minutes 30]
"""
import argparse
import sys
import time

from sqlalchemy.orm import Session

from app import run_queries, upload_graph
from app.findings.store import JobRun, get_interval, open_database
from app.log import event

INGEST_WAIT_SECONDS = 90  # BloodHound ingests uploads in the background


def save_job(job: str, ok: bool) -> None:
    try:
        with Session(open_database()) as s:
            s.add(JobRun(job=job, ok=ok))
            s.commit()
    except Exception as exc:  # history must never stop the worker
        print(f"Could not record job: {type(exc).__name__}", file=sys.stderr)


def current_interval(default: float) -> float:
    try:
        with Session(open_database()) as s:
            return get_interval(s, default)
    except Exception:
        return default


def wait(default: float, sleep=time.sleep) -> None:
    """Sleep in short steps so a new interval from the UI applies soon."""
    waited = 0
    while waited < current_interval(default) * 60:
        sleep(15)
        waited += 15


def cycle(sleep=time.sleep, record=lambda job, ok: None) -> None:
    """One round. A failure is reported and never stops the worker."""
    started = time.monotonic()
    event("cycle_start")
    try:
        failed = upload_graph.main([])
        record("sync", not failed)
        if failed:
            return  # no fresh graph: leave findings as they are
        sleep(INGEST_WAIT_SECONDS)
        record("queries", not run_queries.main([]))
    except Exception as exc:  # keep the worker alive
        event("cycle_error", 40, error=type(exc).__name__)
    finally:
        event("cycle_end", seconds=round(time.monotonic() - started, 1))


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m app.worker")
    p.add_argument("--minutes", type=float, default=30)
    args = p.parse_args(argv)
    while True:
        cycle(record=save_job)
        print(f"\nNext run in {current_interval(args.minutes):g} minutes. "
              "Ctrl+C to stop.", flush=True)
        wait(args.minutes)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
