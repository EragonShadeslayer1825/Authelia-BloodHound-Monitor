import pytest

from app.bloodhound.client import BloodHoundClient


def client(monkeypatch, statuses):
    c = BloodHoundClient("http://x", "id", "key")
    it = iter(statuses)
    monkeypatch.setattr(c, "job_status", lambda job: next(it))
    return c


def test_waits_until_complete(monkeypatch):
    assert client(monkeypatch, [6, 7, 2]).wait_for_ingest(1, sleep=lambda s: None)


@pytest.mark.parametrize("status", [5, 8])
def test_bad_end_raises(monkeypatch, status):
    with pytest.raises(RuntimeError):
        client(monkeypatch, [6, status]).wait_for_ingest(1, sleep=lambda s: None)


def test_timeout_raises(monkeypatch):
    with pytest.raises(RuntimeError):
        client(monkeypatch, [6] * 9).wait_for_ingest(1, limit=10, sleep=lambda s: None)


def test_unreadable_status_falls_back(monkeypatch):
    assert not client(monkeypatch, [None] * 3).wait_for_ingest(1, sleep=lambda s: None)
