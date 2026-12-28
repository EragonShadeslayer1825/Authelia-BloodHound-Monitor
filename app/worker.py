"""Upload the graph, run the queries and send alerts, on separate timers.

    python -m app.worker [--minutes 30]
"""
import argparse
import os
import sys
import time

from sqlalchemy.orm import Session

from app import run_queries, runtime, upload_graph
from app.bloodhound.client import load_env
from app.findings.store import JobRun, get_interval, open_database, set_metric
from app.log import event

BACKOFF = (30, 120)  # seconds before the 2nd and 3rd try
TICK = 15


def save_job(job: str, ok: bool, seconds: float = 0) -> None:
    try:
        with Session(open_database()) as s:
            s.add(JobRun(job=job, ok=ok))
            s.commit()
            if job == "sync":
                set_metric(s, "sync_duration_seconds", seconds)
                for key in ("nodes", "edges"):
                    if key in upload_graph.STATS:
                        set_metric(s, f"graph_{key}", upload_graph.STATS[key])
    except Exception as exc:  # history must never stop the worker
        print(f"Could not record job: {type(exc).__name__}", file=sys.stderr)


def current_interval(key: str, default: float) -> float:
    try:
        with Session(open_database()) as s:
            return get_interval(s, default, key)
    except Exception:
        return default


def attempt(name: str, job, sleep) -> bool:
    """Run a job, retrying with backoff. Never raises."""
    for number, delay in enumerate((*BACKOFF, None), 1):
        try:
            code = job([])
            if not code:
                return True
            if code == 2:  # partial failure is already recorded; a rerun would recount
                return False
        except Exception as exc:  # keep the worker alive
            event("cycle_error", 40, job=name, error=type(exc).__name__)
        if delay is not None:
            event("job_retry", 30, job=name, attempt=number, wait=delay)
            sleep(delay)
    return False


def cycle(record=lambda job, ok, seconds=0: None, sync=True, queries=True,
          sleep=time.sleep) -> bool:
    """One round. Returns False if the sync failed."""
    started = time.monotonic()
    event("cycle_start", sync=sync, queries=queries)
    try:
        if sync:
            ok = attempt("sync", upload_graph.main, sleep)
            record("collect", bool(upload_graph.STATS.get("collected")))
            record("sync", ok, round(time.monotonic() - started, 3))
            if not ok:
                return False  # no fresh graph: leave findings as they are
        if queries:
            record("queries", attempt("queries", run_queries.main, sleep))
        return True
    finally:
        event("cycle_end", seconds=round(time.monotonic() - started, 1))


def main(argv: list[str] | None = None) -> None:
    load_env()
    p = argparse.ArgumentParser(prog="python -m app.worker")
    p.add_argument("--minutes", type=float, help="use for both intervals")
    args = p.parse_args(argv)
    event("app_startup", component="worker")
    defaults = {key: args.minutes or float(os.environ.get(env) or 30) for key, env in (
        ("sync_interval_minutes", "SYNC_INTERVAL_MINUTES"),
        ("query_interval_minutes", "QUERY_INTERVAL_MINUTES"))}
    last = dict.fromkeys(defaults, float("-inf"))
    while True:
        runtime.refresh()
        now = time.monotonic()
        due = {k: now - last[k] >= current_interval(k, d) * 60 for k, d in defaults.items()}
        if any(due.values()):
            cycle(save_job, due["sync_interval_minutes"], due["query_interval_minutes"])
            last.update({k: now for k in due if due[k]})
        time.sleep(TICK)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
