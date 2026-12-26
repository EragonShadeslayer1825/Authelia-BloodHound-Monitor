from test_ui import setup, sign_in, token  # noqa: F401


def test_needs_login(setup):
    client, _ = setup
    r = client.get("/settings", follow_redirects=False)
    assert r.status_code == 303


def test_secrets_hidden_and_interval_saved(setup, monkeypatch):
    client, _ = setup
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example/SECRET")
    monkeypatch.setenv("BLOODHOUND_TOKEN_KEY", "TOPSECRET")
    sign_in(client)
    assert "SECRET" not in client.get("/settings").text
    csrf = token(client, "/settings")
    bad = client.post("/settings/interval", data={"csrf": csrf, "minutes": "0"})
    assert bad.status_code == 400
    client.post("/settings/interval", data={"csrf": csrf, "minutes": "5"})
    assert 'value="5"' in client.get("/settings").text


def test_interval_needs_csrf(setup):
    client, _ = setup
    sign_in(client)
    r = client.post("/settings/interval", data={"csrf": "x", "minutes": "5"})
    assert r.status_code == 403
