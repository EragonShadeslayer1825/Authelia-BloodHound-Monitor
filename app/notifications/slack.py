"""Send Slack alerts for new and reopened findings.

    python -m app.notifications.slack     (sends a test message)

The webhook URL is a secret: it is never printed or stored.
"""
import os
import sys
import time
from datetime import datetime, timezone

import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.bloodhound.client import load_env
from app.findings.store import Alert, Finding
from app.log import event

MAX_ATTEMPTS = 5  # across runs


def escape(text: str) -> str:
    """Stop names from the source becoming Slack mentions or links."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:500]


def message(f: Finding, bloodhound_url: str) -> str:
    return "\n".join([
        f":rotating_light: *BloodHound finding #{f.id}: {escape(f.query_name)}*",
        f"Severity: {escape(f.severity).title()}",
        f"Affected: {escape(f.summary)}",
        f"First seen: {f.first_seen:%Y-%m-%d %H:%M} UTC",
        f"Last seen: {f.last_seen:%Y-%m-%d %H:%M} UTC",
        f"Remediation: {escape(f.remediation)}",
        f"BloodHound: {bloodhound_url.rstrip('/')}/ui/explore",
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
    sent = 0
    for alert, finding in pending:
        error = post(webhook, message(finding, bloodhound_url), sleep=sleep)
        alert.attempts += 1
        alert.error = error
        alert.status = "failed" if error else "sent"
        if not error:
            alert.sent_at = datetime.now(timezone.utc)
            sent += 1
        event("slack_alert", 40 if error else 20, finding=finding.id, status=alert.status)
        session.commit()  # record each send, so a crash does not repeat it
        sleep(1)  # webhooks allow about one message per second
    print(f"Slack: {sent} sent, {len(pending) - sent} failed.")
    return sent


if __name__ == "__main__":
    load_env()
    url = os.environ.get("SLACK_WEBHOOK_URL")
    if not url:
        sys.exit("SLACK_WEBHOOK_URL is not set in .env")
    problem = post(url, ":white_check_mark: Test alert from the Authelia monitor")
    sys.exit(f"Failed: {problem}" if problem else 0)
