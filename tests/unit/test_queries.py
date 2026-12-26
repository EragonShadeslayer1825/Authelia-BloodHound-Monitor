from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cypher_guard import check_read_only
from app.findings.store import Alert, Finding, Query, open_database
from app.queries import export_yaml, import_yaml
from app.run_queries import run, saved_queries
from app.ui.main import create_app
from tests.unit.test_findings import EMPTY, Fake, graph
from tests.unit.test_ui import PW, sign_in, token

SEED = Path(__file__).resolve().parents[2] / "queries" / "default.yml"
GOOD = "MATCH (n:Authelia_User) WHERE n.name = 'delete me' RETURN n // set"


@pytest.mark.parametrize("bad", [
    "", "MATCH (n) DETACH DELETE n", "match (n) sEt n.a = 1 return n",
    "MATCH (n) RETURN n; DROP x", "CALL db.labels()", "CREATE (n) RETURN n",
    "MATCH (n) /* x */ REMOVE n.a RETURN n", "MATCH (n) WHERE n.a='\\u0027 RETURN n",
    "MATCH (n) RETURN 'open", "MATCH (n)"])
def test_unsafe_queries_rejected(bad):
    with pytest.raises(ValueError):
        check_read_only(bad)


def test_words_in_strings_and_comments_are_fine():
    check_read_only(GOOD)


@pytest.fixture
def url(tmp_path):
    return f"sqlite:///{(tmp_path / 'q.db').as_posix()}"


def test_seed_then_export_and_import(url):
    with Session(open_database(url)) as s:
        assert len(saved_queries(s, SEED)) == 3
        assert import_yaml(s, export_yaml(s)) == 3


def test_invalid_import_saves_nothing(url):
    text = ("queries:\n- {id: a, name: A, severity: low, cypher: 'MATCH (n) RETURN n'}\n"
            "- {id: b, name: B, severity: low, cypher: 'MATCH (n) DELETE n'}\n")
    with Session(open_database(url)) as s:
        with pytest.raises(ValueError):
            import_yaml(s, text)
        assert not s.scalars(select(Query)).all()


def test_limit_and_alerting_flags(url):
    q = {"id": "q", "name": "Q", "severity": "low", "cypher": "MATCH (n) RETURN n",
         "alerting": False, "result_limit": 1}
    two = graph()
    two["edges"].append({"source": "2", "target": "1", "kind": "x"})
    with Session(open_database(url)) as s:
        run(Fake(graph()), s, [q])
        assert not s.scalars(select(Alert)).all()
        two["edges"].reverse()
        run(Fake(two), s, [q])  # truncated: the first finding must stay open
        assert {f.status for f in s.scalars(select(Finding))} == {"open"}
        run(Fake(EMPTY), s, [q])
        assert {f.status for f in s.scalars(select(Finding))} == {"resolved"}


def test_ui_add_test_toggle_delete(url):
    client = TestClient(create_app(PW, url, client_factory=lambda: Fake(graph())))
    assert client.get("/queries", follow_redirects=False).status_code == 303
    sign_in(client)
    form = {"new": "1", "id": "mine", "name": "Mine", "severity": "low", "cypher": GOOD,
            "enabled": "on", "csrf": token(client, "/queries/new")}
    assert "carol -&gt; dev" in client.post("/queries/test", data=form).text
    bad = client.post("/queries/save", data={**form, "cypher": "MATCH (n) DELETE n"})
    assert bad.status_code == 400
    assert client.post("/queries/save", data=form).status_code == 200
    assert client.post("/queries/save", data=form).status_code == 400  # duplicate id
    assert "id: mine" in client.get("/queries/export").text
    client.post("/queries/mine/toggle", data={"csrf": form["csrf"]})
    with Session(open_database(url)) as s:
        assert s.get(Query, "mine").enabled is False
    client.post("/queries/mine/delete", data={"csrf": form["csrf"], "confirm": "on"})
    with Session(open_database(url)) as s:
        assert s.get(Query, "mine") is None
