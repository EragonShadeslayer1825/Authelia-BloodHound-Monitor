"""Fixtures -> graph -> findings -> Slack, with BloodHound and Slack faked."""
from pathlib import Path

from sqlalchemy.orm import Session

from app.collectors.authelia_file_collector import collect_authelia_data
from app.findings.store import open_database
from app.notifications import slack
from app.opengraph.mapper import map_to_opengraph
from app.run_queries import HAS_DATA, run

FIX = Path(__file__).resolve().parents[1] / "fixtures"


def test_end_to_end(monkeypatch):
    data = collect_authelia_data(FIX / "configuration.yml", FIX / "users_database.yml",
                                 "it", FIX)
    payload, _ = map_to_opengraph(data)
    nodes = {n["id"]: {"label": n["properties"]["name"], "objectId": n["id"]}
             for n in payload["graph"]["nodes"]}
    edges = [{"source": e["start"]["value"], "target": e["end"]["value"], "kind": e["kind"]}
             for e in payload["graph"]["edges"] if e["kind"] == "Authelia_MemberOf"]

    class Fake:
        def cypher(self, q):
            return {"nodes": nodes, "edges": [] if q == HAS_DATA else edges}

    sent = []
    monkeypatch.setattr(slack, "post", lambda url, text, **kw: sent.append(text) or "")
    query = {"id": "q", "name": "Q", "severity": "high", "cypher": "MATCH (n) RETURN n"}
    with Session(open_database("sqlite://")) as s:
        for _ in range(2):
            run(Fake(), s, [query])
            slack.send_pending(s, "hook", "http://bh", sleep=lambda x: None)
    assert len(sent) == len(edges) > 0
