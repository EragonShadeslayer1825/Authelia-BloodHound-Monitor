import pytest
import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.findings.store import Alert, open_database, record_success
from app.notifications import slack

Q = {"id": "q1", "name": "Q", "severity": "high"}
FOUND = {"nodes": {"1": {"label": "<!channel>", "objectId": "u:x"}}, "edges": []}
EMPTY = {"nodes": {}, "edges": []}
HOOK = "https://hooks.example/SECRET"


class Reply:
    def __init__(self, status):
        self.status_code, self.ok, self.headers = status, status < 400, {}


@pytest.fixture
def session():
    with Session(open_database("sqlite://")) as s:
        yield s


@pytest.fixture
def sent(monkeypatch):
    log = []
    monkeypatch.setattr(slack.requests, "post",
                        lambda url, json, timeout: log.append(json["text"]) or Reply(200))
    return log


def send(session):
    return slack.send_pending(session, HOOK, "http://bh", sleep=lambda s: None)


def test_alerts_once_and_again_on_reopen(session, sent):
    record_success(session, Q, FOUND)
    assert send(session) == 1
    record_success(session, Q, FOUND)
    assert send(session) == 0
    record_success(session, Q, EMPTY)
    record_success(session, Q, FOUND)
    assert send(session) == 1
    assert "<!channel>" not in sent[0]


def test_failure_is_kept_for_retry_without_leaking_url(session, monkeypatch):
    def broken(url, json, timeout):
        raise requests.ConnectionError(url)
    monkeypatch.setattr(slack.requests, "post", broken)
    record_success(session, Q, FOUND)
    assert send(session) == 0
    alert = session.scalars(select(Alert)).one()
    assert alert.status == "failed" and "SECRET" not in alert.error
    monkeypatch.setattr(slack.requests, "post", lambda url, json, timeout: Reply(200))
    assert send(session) == 1


def test_no_webhook_keeps_alert_pending(session):
    record_success(session, Q, FOUND)
    assert slack.send_pending(session, None, "http://bh") == 0
    assert session.scalars(select(Alert)).one().status == "pending"


def test_rejected_request_is_not_retried(monkeypatch):
    calls = []
    monkeypatch.setattr(slack.requests, "post",
                        lambda *a, **k: calls.append(1) or Reply(404))
    assert slack.post(HOOK, "x", sleep=lambda s: None) == "HTTP 404"
    assert len(calls) == 1
