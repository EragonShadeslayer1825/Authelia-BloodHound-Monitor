from app import worker


def test_failed_upload_skips_queries(monkeypatch):
    ran = []
    monkeypatch.setattr(worker.upload_graph, "main", lambda a: 1)
    monkeypatch.setattr(worker.run_queries, "main", lambda a: ran.append(1))
    worker.cycle(sleep=lambda s: None)
    assert not ran
