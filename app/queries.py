"""Saved queries: validation, storage and YAML import/export."""
import re

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cypher_guard import check_read_only
from app.findings.store import Finding, Query

SEVERITIES = ["critical", "high", "medium", "low"]
TEXT_FIELDS = ["name", "description", "cypher", "severity", "remediation", "owner"]
FIELDS = ["id", *TEXT_FIELDS, "tags", "result_limit", "enabled", "alerting",
          "interval_minutes", "dedup"]


def clean(raw: dict) -> dict:
    """Return a complete, validated query, or raise ValueError."""
    if not isinstance(raw, dict):
        raise ValueError("Each query must be a mapping")
    q = {f: str(raw.get(f) or "").strip() for f in ["id", *TEXT_FIELDS]}
    if not q["id"]:  # the specification's YAML format has no id
        q["id"] = re.sub(r"[^a-z0-9]+", "-", q["name"].lower()).strip("-")[:100]
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", q["id"]):
        raise ValueError("ID may use lowercase letters, digits and hyphens (max 100)")
    if not 0 < len(q["name"]) <= 200:
        raise ValueError("Name is required (max 200 characters)")
    if q["severity"] not in SEVERITIES:
        raise ValueError(f"Severity must be one of {', '.join(SEVERITIES)}")
    check_read_only(q["cypher"])
    tags = raw.get("tags") or []
    if isinstance(tags, str):
        tags = tags.split(",")
    if not isinstance(tags, list):
        raise ValueError("Tags must be a list")
    q["tags"] = [str(t).strip() for t in tags if str(t).strip()]
    try:
        q["result_limit"] = int(raw.get("result_limit") or 500)
    except (TypeError, ValueError):
        raise ValueError("Result limit must be a number") from None
    if not 1 <= q["result_limit"] <= 5000:
        raise ValueError("Result limit must be between 1 and 5000")
    try:
        q["interval_minutes"] = int(raw.get("interval_minutes") or 0)
    except (TypeError, ValueError):
        raise ValueError("Schedule must be a number of minutes") from None
    if not 0 <= q["interval_minutes"] <= 10080:
        raise ValueError("Schedule must be 0 to 10080 minutes")
    q["dedup"] = str(raw.get("dedup") or "row")
    if q["dedup"] not in ("row", "source"):
        raise ValueError("Dedup must be row or source")
    for flag in ("enabled", "alerting"):
        value = raw.get(flag, True)
        if not isinstance(value, bool):
            raise ValueError(f"{flag} must be true or false")
        q[flag] = value
    return q


def as_dict(row: Query) -> dict:
    return {f: getattr(row, f) for f in FIELDS}


def save(session: Session, query: dict) -> None:
    row = session.get(Query, query["id"]) or Query(id=query["id"])
    for field in FIELDS:
        setattr(row, field, query[field])
    session.add(row)


def import_yaml(session: Session, text: str) -> int:
    """All or nothing: nothing is saved if any query is invalid."""
    try:
        items = yaml.safe_load(text)["queries"]
        if not isinstance(items, list):
            raise ValueError("'queries' must be a list")
    except (yaml.YAMLError, KeyError, TypeError):
        raise ValueError("Expected YAML with a top-level 'queries' list") from None
    queries = [clean(item) for item in items]
    if len({q["id"] for q in queries}) != len(queries):
        raise ValueError("Query ids must be unique")
    for q in queries:
        save(session, q)
    session.commit()
    return len(queries)


def all_queries(session: Session) -> list[Query]:
    return list(session.scalars(select(Query).order_by(Query.name)))


def export_yaml(session: Session) -> str:
    return yaml.safe_dump({"queries": [as_dict(q) for q in all_queries(session)]},
                          sort_keys=False, allow_unicode=True)


def delete(session: Session, query_id: str) -> None:
    """Remove a query and close its findings, which nothing would update."""
    row = session.get(Query, query_id)
    if row is None:
        return
    for f in session.scalars(select(Finding).where(
            Finding.query_id == query_id, Finding.status.in_(["open", "acknowledged"]))):
        f.status = "resolved"
    session.delete(row)
    session.commit()
