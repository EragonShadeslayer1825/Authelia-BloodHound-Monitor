from app.notifications.slack import explore_url
from test_ui import setup  # noqa: F401


def test_explore_url():
    assert explore_url("http://b/").endswith("/ui/explore")
    assert "cypherSearch=" in explore_url("http://b", "MATCH (n) RETURN n")


def test_metrics_needs_token(setup, monkeypatch):
    client, _ = setup
    assert client.get("/metrics").status_code == 404
    monkeypatch.setenv("METRICS_TOKEN", "t")
    r = client.get("/metrics", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
