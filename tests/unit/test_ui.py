import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.findings.store import Finding, open_database, record_success
from app.ui.main import create_app

PW = "correct-horse-battery"


@pytest.fixture
def setup(tmp_path):
    url = f"sqlite:///{(tmp_path / 't.db').as_posix()}"
    with Session(open_database(url)) as s:
        record_success(s, {"id": "q", "name": "Q", "severity": "high"},
                       {"nodes": {"1": {"label": "<script>x</script>"}}, "edges": []})
    return TestClient(create_app(PW, url)), url


def token(client, path):
    return re.search(r'name="csrf" value="([^"]+)"', client.get(path).text)[1]


def sign_in(client, pw=PW):
    return client.post("/login", data={"csrf": token(client, "/login"), "pw": pw})


def status(url):
    with Session(open_database(url)) as s:
        return s.scalars(select(Finding)).one().status


def test_pages_need_login(setup):
    client, url = setup
    for path in ("/", "/findings", "/findings/1"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
    client.post("/findings/1/status", data={"status": "resolved"})
    assert status(url) == "open"


def test_login_view_and_acknowledge(setup):
    client, url = setup
    assert sign_in(client).status_code == 200
    assert "<script>x" not in client.get("/findings").text
    client.post("/findings/1/status",
                data={"csrf": token(client, "/findings/1"), "status": "acknowledged"})
    assert status(url) == "acknowledged"


def test_bad_csrf_is_rejected(setup):
    client, url = setup
    sign_in(client)
    r = client.post("/findings/1/status", data={"csrf": "nope", "status": "resolved"})
    assert r.status_code == 403 and status(url) == "open"


def test_login_is_rate_limited(setup):
    client, _ = setup
    for _ in range(5):
        assert sign_in(client, "wrong").status_code == 401
    assert sign_in(client).status_code == 429


def test_health_and_short_password(setup):
    client, _ = setup
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    with pytest.raises(ValueError):
        create_app("short")


def test_status_filter(setup):
    client, _ = setup
    sign_in(client)
    assert "/findings/1" in client.get("/findings?status=open").text
    assert "No findings." in client.get("/findings?status=resolved").text
