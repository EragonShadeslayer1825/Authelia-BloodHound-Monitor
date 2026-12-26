import requests

from app.bloodhound.client import BloodHoundClient


def test_read_retries_then_succeeds(monkeypatch):
    client = BloodHoundClient("http://x", "id", "key")
    calls = []

    def fake(method, uri, body):
        calls.append(1)
        if len(calls) < 3:
            raise requests.ConnectionError()
        r = requests.Response()
        r.status_code = 200
        return r

    monkeypatch.setattr(client, "request", fake)
    assert client._read("/q", b"", sleep=lambda s: None).status_code == 200
    assert len(calls) == 3
