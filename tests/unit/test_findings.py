import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.findings.store import Finding, QueryRun, open_database
from app.run_queries import HAS_DATA, run

Q = {"id": "q1", "name": "Q", "severity": "high", "cypher": "MATCH (n) RETURN n", "remediation": "fix"}
EMPTY = {"nodes": {}, "edges": []}


def graph(a="1", b="2"):
    return {"nodes": {a: {"label": "carol", "objectId": "u:carol"},
                      b: {"label": "dev", "objectId": "g:dev"}},
            "edges": [{"source": a, "target": b, "kind": "Authelia_MemberOf"}]}


class Fake:
    def __init__(self, answer, has_data=True):
        self.answer, self.has_data = answer, has_data

    def cypher(self, query):
        if query == HAS_DATA:
            return {"nodes": {"1": {}} if self.has_data else {}, "edges": []}
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.fixture
def session():
    with Session(open_database("sqlite://")) as s:
        yield s


def one(session):
    return session.scalars(select(Finding)).one()


def test_same_result_is_one_finding_even_if_internal_ids_change(session):
    run(Fake(graph()), session, [Q])
    run(Fake(graph("77", "88")), session, [Q])
    assert one(session).occurrence_count == 2


def test_resolve_then_reopen(session):
    run(Fake(graph()), session, [Q])
    run(Fake(EMPTY), session, [Q])
    assert one(session).status == "resolved"
    run(Fake(graph()), session, [Q])
    assert one(session).status == "open"


@pytest.mark.parametrize("status", ["acknowledged", "false_positive"])
def test_manual_status_kept_while_present(session, status):
    run(Fake(graph()), session, [Q])
    one(session).status = status
    session.commit()
    run(Fake(graph()), session, [Q])
    assert one(session).status == status


def test_failed_query_resolves_nothing(session):
    run(Fake(graph()), session, [Q])
    assert run(Fake(RuntimeError("timeout")), session, [Q]) == 1
    assert one(session).status == "open"
    assert [r.ok for r in session.scalars(select(QueryRun))] == [True, False]


def test_missing_graph_resolves_nothing(session):
    run(Fake(graph()), session, [Q])
    with pytest.raises(RuntimeError):
        run(Fake(EMPTY, has_data=False), session, [Q])
    assert one(session).status == "open"
