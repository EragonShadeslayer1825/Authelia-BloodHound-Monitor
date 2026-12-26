from app.bloodhound.client import BloodHoundClient
from app.run_queries import describe


class Fake:
    def __init__(self, status, data=None):
        self.status_code, self.ok, self.text = status, status < 400, ""
        self._data = data

    def json(self):
        return {"data": self._data}


def test_no_results_is_empty_not_error(monkeypatch):
    c = BloodHoundClient("http://x", "id", "key")
    monkeypatch.setattr(c, "request", lambda *a: Fake(404))
    assert describe(c.cypher("MATCH (n) RETURN n")) == []


def test_edges_are_described(monkeypatch):
    c = BloodHoundClient("http://x", "id", "key")
    data = {"nodes": {"1": {"label": "carol"}, "2": {"label": "dev"}},
            "edges": [{"source": "1", "target": "2"}]}
    monkeypatch.setattr(c, "request", lambda *a: Fake(200, data))
    assert describe(c.cypher("q")) == ["carol -> dev"]
