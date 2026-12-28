"""Send Slack alerts for new and reopened findings.

    python -m app.notifications.slack     (sends a test message)

The webhook URL is a secret: it is never printed or stored.
"""
import base64
import os
import sys
import time
from datetime import datetime, timezone
from urllib.parse import quote

import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.bloodhound.client import load_env
from app.findings.store import Alert, Finding, Query, open_database
from app.log import event

MAX_ATTEMPTS = 5  # across runs


def escape(text: str) -> str:
    """Stop names from the source becoming Slack mentions or links."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:500]


KINDS = {"user": "Users", "group": "Groups", "all-users": "Groups", "app": "Applications",
         "policy": "Policies", "oidc-client": "OIDC clients", "mfa": "MFA methods",
         "redirect-uri": "Redirect URIs", "scope": "Scopes"}


def affected(f: Finding) -> list[str]:
    """'Users: alice' style lines; the kind comes from the stable node ID."""
    row = f.row or {}
    ids = [row[k] for k in ("source", "target", "node") if row.get(k)]
    names = f.summary.split(" -> ") if len(ids) == 2 else [f.summary.split(" -> ")[0]]
    found: dict[str, list[str]] = {}
    for node_id, name in zip(ids, names):
        parts = str(node_id).lower().split(":")
        kind = KINDS.get(parts[2]) if len(parts) > 3 else None
        if kind:
            found.setdefault(kind, []).append(escape(name))
    lines = [f"{kind}: {', '.join(found[kind])}" for kind in KINDS.values() if kind in found]
    if len(ids) == 1 and " -> " in f.summary:
        lines.append(f"Reaches: {escape(f.summary.split(' -> ', 1)[1])}")
    ids_line = ", ".join(escape(i) for i in ids)
    if ids_line:
        lines.append(f"Node IDs: {ids_line}")
    return lines or [f"Affected: {escape(f.summary)}"]


def explore_url(bloodhound_url: str, cypher: str = "") -> str:
    """Open BloodHound's Cypher search with the query filled in."""
    url = f"{bloodhound_url.rstrip('/')}/ui/explore"
    if not cypher:
        return url
    encoded = quote(base64.b64encode(cypher.encode()).decode(), safe="")
    return f"{url}?exploreSearchTab=cypher&searchType=cypher&cypherSearch={encoded}"


def message(f: Finding, bloodhound_url: str, description: str = "",
            cypher: str = "") -> str:
    return "\n".join([
        f":rotating_light: *BloodHound finding #{f.id}: {escape(f.query_name)}*",
        f"Severity: {escape(f.severity).title()}",
        "Why it matters: " + escape(description or
            f"This matched the {f.severity} risk check '{f.query_name}'."),
        *affected(f),
        f"Path: {escape(f.summary)}",
        f"First seen: {f.first_seen:%Y-%m-%d %H:%M} UTC",
        f"Last seen: {f.last_seen:%Y-%m-%d %H:%M} UTC",
        f"Remediation: {escape(f.remediation)}",
        f"BloodHound: {explore_url(bloodhound_url, cypher)}",
        f"Details: {os.environ.get('APP_BASE_URL', 'http://localhost:8000').rstrip('/')}/findings/{f.id}",
    ])


def post(url: str, text: str, tries: int = 3, sleep=time.sleep) -> str:
    """Return "" on success, else a short error that does not contain the URL."""
    error = ""
    for attempt in range(tries):
        wait = 2 ** attempt
        try:
            r = requests.post(url, json={"text": text}, timeout=10)
        except requests.RequestException as exc:
            error = type(exc).__name__
        else:
            if r.ok:
                return ""
            error = f"HTTP {r.status_code}"
            if r.status_code == 429:
                wait = min(int(r.headers.get("Retry-After", wait)), 60)
            elif r.status_code < 500:
                break  # retrying a rejected request will not help
        if attempt + 1 < tries:
            sleep(wait)
    return error


def send_pending(session: Session, webhook: str | None, bloodhound_url: str,
                 sleep=time.sleep) -> int:
    """Send queued alerts. Returns how many were sent."""
    pending = session.execute(
        select(Alert, Finding).join(Finding, Finding.id == Alert.finding_id)
        .where(Alert.status.in_(["pending", "failed"]), Alert.attempts < MAX_ATTEMPTS,
               Finding.status == "open")).all()
    if not pending:
        return 0
    if not webhook:
        print(f"Slack not configured; {len(pending)} alert(s) waiting.")
        return 0
    order = ["critical", "high", "medium", "low"]
    pending = sorted(pending, key=lambda x: (order.index(x[1].severity)
                                             if x[1].severity in order else 4, x[1].id))
    cap = max(int(os.environ.get("SLACK_MAX_ALERTS") or 1000), 1)
    rest = pending[cap - 1:] if len(pending) > cap else []
    sent = 0
    for alert, finding in pending[:len(pending) - len(rest)]:
        query = session.get(Query, finding.query_id)
        text = message(finding, bloodhound_url, query.description if query else "",
                       query.cypher if query else "")
        error = post(webhook, text, sleep=sleep)
        alert.attempts += 1
        alert.error = error
        alert.status = "failed" if error else "sent"
        if not error:
            alert.sent_at = datetime.now(timezone.utc)
            sent += 1
        event("slack_alert", 40 if error else 20, finding=finding.id, status=alert.status)
        session.commit()  # record each send, so a crash does not repeat it
        sleep(1)  # webhooks allow about one message per second
    if rest:  # one digest instead of flooding the channel
        base = os.environ.get("APP_BASE_URL", "http://localhost:8000").rstrip("/")
        lines = [f":rotating_light: *{len(rest)} more BloodHound findings*"]
        lines += [f"{escape(f.severity)}: {escape(f.query_name)}: {escape(f.summary)[:150]} "
                  f"({base}/findings/{f.id})" for _, f in rest[:20]]
        lines.append(f"All findings: {base}/findings?status=open")
        error = post(webhook, "\n".join(lines), sleep=sleep)
        for alert, _ in rest:
            alert.attempts += 1
            alert.error = error
            alert.status = "failed" if error else "sent"
            if not error:
                alert.sent_at = datetime.now(timezone.utc)
                sent += 1
        event("slack_digest", 40 if error else 20, findings=len(rest), ok=not error)
        session.commit()
    print(f"Slack: {sent} sent, {len(pending) - sent} failed.")
    return sent


if __name__ == "__main__":
    load_env()
    if sys.argv[1:2] == ["--preview"]:  # print one finding's alert, send nothing
        with Session(open_database()) as s:
            finding = s.get(Finding, int(sys.argv[2]))
            if finding is None:
                sys.exit("No finding with that ID")
            query = s.get(Query, finding.query_id)
            print(message(finding, os.environ.get("BLOODHOUND_PUBLIC_URL", "http://localhost:8080"),
                          query.description if query else "",
                          query.cypher if query else ""))
        sys.exit(0)
    url = os.environ.get("SLACK_WEBHOOK_URL")
    if not url:
        sys.exit("SLACK_WEBHOOK_URL is not set in .env")
    problem = post(url, ":white_check_mark: Test alert from the Authelia monitor")
    sys.exit(f"Failed: {problem}" if problem else 0)
