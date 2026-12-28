"""Save query results as findings, without duplicates.

open -> (not returned by a successful run) -> resolved -> (returns) -> open
acknowledged stays acknowledged while present; false_positive never changes.
"""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import JSON, URL, DateTime, String, UniqueConstraint, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from app.log import event


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("query_id", "dedupe_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    query_id: Mapped[str] = mapped_column(String(100), index=True)
    query_name: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    dedupe_key: Mapped[str] = mapped_column(String(64))
    summary: Mapped[str]
    row: Mapped[dict] = mapped_column(JSON)
    remediation: Mapped[str] = mapped_column(default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    occurrence_count: Mapped[int] = mapped_column(default=1)


class QueryRun(Base):
    __tablename__ = "query_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    query_id: Mapped[str] = mapped_column(String(100), index=True)
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ok: Mapped[bool]
    rows: Mapped[int] = mapped_column(default=0)
    error: Mapped[str] = mapped_column(default="")


class JobRun(Base):
    __tablename__ = "job_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    job: Mapped[str] = mapped_column(String(20), index=True)
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ok: Mapped[bool]


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(50), primary_key=True)
    value: Mapped[str] = mapped_column(String(200))


def get_interval(session: Session, default: float = 30,
                 key: str = "interval_minutes") -> float:
    row = session.get(Setting, key) or session.get(Setting, "interval_minutes")
    return float(row.value) if row else default


def set_interval(session: Session, minutes: int, key: str = "interval_minutes") -> None:
    session.merge(Setting(key=key, value=str(minutes)))
    session.commit()


def set_metric(session: Session, name: str, value: float) -> None:
    session.merge(Setting(key=f"metric:{name}", value=str(value)))
    session.commit()


class Query(Base):
    __tablename__ = "queries"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(default="")
    cypher: Mapped[str]
    severity: Mapped[str] = mapped_column(String(20))
    remediation: Mapped[str] = mapped_column(default="")
    owner: Mapped[str] = mapped_column(default="")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    result_limit: Mapped[int] = mapped_column(default=500)
    enabled: Mapped[bool] = mapped_column(default=True)
    alerting: Mapped[bool] = mapped_column(default=True)
    interval_minutes: Mapped[int] = mapped_column(default=0, server_default="0")
    dedup: Mapped[str] = mapped_column(String(10), default="row", server_default="row")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                 onupdate=_now)


class Alert(Base):
    """Slack delivery state, one per finding."""

    __tablename__ = "alerts"

    finding_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    attempts: Mapped[int] = mapped_column(default=0)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str] = mapped_column(default="")


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    action: Mapped[str] = mapped_column(String(50))
    detail: Mapped[str] = mapped_column(default="")


def audit(session: Session, action: str, **detail) -> None:
    """Store who-did-what. Never pass secrets in detail."""
    session.add(AuditLog(action=action, detail=json.dumps(detail)))
    session.commit()
    event("audit", action=action, **detail)


def _queue_alert(session: Session, finding_id: int) -> None:
    alert = session.get(Alert, finding_id) or Alert(finding_id=finding_id)
    alert.status, alert.attempts, alert.sent_at, alert.error = "pending", 0, None, ""
    session.add(alert)


def open_database(url=None):
    """DATABASE_URL, else PostgreSQL from DB_HOST/..., else local SQLite."""
    url = url or os.environ.get("DATABASE_URL")
    if not url and os.environ.get("DB_HOST"):
        url = URL.create("postgresql+psycopg", username=os.environ.get("DB_USER", "monitor"),
                         password=os.environ["DB_PASSWORD"], host=os.environ["DB_HOST"],
                         database=os.environ.get("DB_NAME", "monitor"))
    if not url:
        Path("data").mkdir(exist_ok=True)
        url = "sqlite:///data/monitor.db"
    engine = create_engine(url, pool_pre_ping=True)
    from app.migrate import upgrade  # here to avoid a circular import
    upgrade(engine)
    return engine


def result_rows(result: dict) -> list[tuple[str, dict]]:
    """Turn a BloodHound graph answer into (readable summary, stable row) pairs.

    Rows use objectId, not BloodHound's internal numbers, which can change.
    """
    nodes = result["nodes"]

    def oid(key):
        return nodes.get(str(key), {}).get("objectId") or str(key)

    def label(key):
        return nodes.get(str(key), {}).get("label") or str(key)

    if result["edges"]:
        return [(f"{label(e['source'])} -> {label(e['target'])}",
                 {"source": oid(e["source"]), "target": oid(e["target"]),
                  "kind": e.get("kind") or e.get("label") or ""})
                for e in result["edges"]]
    return [(label(k), {"node": oid(k)}) for k in nodes]


def group_by_source(rows: list[tuple[str, dict]]) -> list[tuple[str, dict]]:
    """One row per starting node, listing its targets in the summary."""
    found: dict[str, tuple[str, set, set]] = {}
    for summary, row in rows:
        key = row.get("source") or row.get("node")
        name, _, target = summary.partition(" -> ")
        entry = found.setdefault(key, (name, set(), set()))
        entry[1].update([target] if target else [])
        entry[2].update([row["target"]] if row.get("target") else [])
    return [(f"{name} -> {', '.join(sorted(t))}" if t else name, {"source": key, "targets": sorted(ids)})
            for key, (name, t, ids) in found.items()]


def dedupe_key(query_id: str, row: dict) -> str:
    text = json.dumps([query_id, row], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def record_success(session: Session, query: dict, result: dict,
                   complete: bool = True) -> dict[str, list[str]]:
    """Apply one successful run. Returns what changed.

    A run cut off by the result limit (complete=False) resolves nothing.
    """
    qid = query["id"]
    existing = {f.dedupe_key: f for f in
                session.scalars(select(Finding).where(Finding.query_id == qid))}
    rows = result_rows(result)
    if query.get("dedup") == "source":
        rows = group_by_source(rows)
    # identity excludes "targets", so a finding keeps its history when they change
    current = {dedupe_key(qid, {k: v for k, v in row.items() if k != "targets"}):
               (summary, row) for summary, row in rows}
    changes = {"new": [], "reopened": [], "resolved": []}
    now = _now()

    for key, (summary, row) in current.items():
        f = existing.get(key)
        if f is None:
            f = Finding(
                query_id=qid, query_name=query["name"], severity=query["severity"],
                dedupe_key=key, summary=summary, row=row,
                remediation=query.get("remediation", ""))
            session.add(f)
            session.flush()  # assigns f.id
            if query.get("alerting", True):
                _queue_alert(session, f.id)
            changes["new"].append(summary)
            continue
        if f.status == "resolved":
            f.status = "open"
            changes["reopened"].append(summary)
            if query.get("alerting", True):
                _queue_alert(session, f.id)
        if "targets" in row:
            old = (f.row or {}).get("targets")  # None: saved by an older version
            added = set(row["targets"]) - set(old) if old is not None else set()
            if not complete and old:
                row = {**row, "targets": sorted(set(old) | set(row["targets"]))}
            if added and f.status in ("open", "acknowledged") and summary not in changes["reopened"]:
                f.status = "open"
                changes.setdefault("changed", []).append(summary)
                if query.get("alerting", True):
                    _queue_alert(session, f.id)
            f.row = row
        f.last_seen, f.occurrence_count = now, f.occurrence_count + 1
        f.summary, f.query_name, f.severity = summary, query["name"], query["severity"]
        f.remediation = query.get("remediation", "")

    for key, f in existing.items() if complete else ():
        if key not in current and f.status in ("open", "acknowledged"):
            f.status = "resolved"
            changes["resolved"].append(f.summary)

    session.add(QueryRun(query_id=qid, ok=True, rows=len(current)))
    session.commit()
    for name, kind in (("finding_created", "new"), ("finding_updated", "reopened"),
                       ("finding_resolved", "resolved"),
                       ("finding_updated", "changed")):
        if changes.get(kind):
            event(name, query=qid, count=len(changes[kind]))
    updated = len(current) - len(changes["new"])
    if updated:
        event("finding_updated", 10, query=qid, count=updated)
    return changes


def record_failure(session: Session, query: dict, error: str) -> None:
    """A failed run is logged and leaves findings untouched."""
    session.add(QueryRun(query_id=query["id"], ok=False, error=error[:500]))
    session.commit()
