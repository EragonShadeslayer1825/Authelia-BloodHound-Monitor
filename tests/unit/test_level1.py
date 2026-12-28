import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import queries, runtime
from app.cypher_guard import check_read_only
from app.findings.store import AuditLog, open_database, record_success
from app.ui.main import create_app

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for env in [*runtime.KEYS.values(), *runtime.PATHS]:
        monkeypatch.delenv(env, raising=False)
    runtime._original.clear()
    yield
    for env in [*runtime.KEYS.values(), *runtime.PATHS]:
        os.environ.pop(env, None)
    runtime._original.clear()


def test_query_without_id_gets_one():
    q = queries.clean({"name": "Groups with broad access", "severity": "high",
                       "cypher": "MATCH p=(a)-[]->(b) RETURN p"})
    assert q["id"] == "groups-with-broad-access"


@pytest.mark.parametrize("tail", ["g.name AS group", "u, count(a)", "size(apps)"])
def test_table_results_rejected(tail):
    with pytest.raises(ValueError):
        check_read_only(f"MATCH (g) RETURN {tail}")


def test_added_target_alerts_again_but_removal_does_not():
    nodes = {str(i): {"label": x, "objectId": x} for i, x in enumerate("gab")}

    def result(*targets):
        return {"nodes": nodes, "edges": [{"source": "0", "target": t} for t in targets]}

    q = {"id": "q", "name": "Q", "severity": "high", "dedup": "source"}
    with Session(open_database("sqlite://")) as s:
        record_success(s, q, result("1"))
        assert record_success(s, q, result("1", "2"))["changed"] == ["g -> a, b"]
        assert "changed" not in record_success(s, q, result("1"))


def test_settings_validation_and_override(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTHELIA_CONFIG_DIR", str(tmp_path))
    with Session(open_database("sqlite://")) as s:
        for bad in ({"authelia_dir": str(tmp_path.parent)},
                    {"bloodhound_url": "http://remote.example.com"}):
            with pytest.raises(ValueError):
                runtime.save(s, bad)
        runtime.save(s, {"authelia_dir": str(tmp_path / "x"), "log_level": "debug"})
        runtime.apply(s)
        assert os.environ["LOG_LEVEL"] == "DEBUG"
        assert os.environ["AUTHELIA_USERS_PATH"].endswith("users_database.yml")
        runtime.save(s, {"authelia_dir": "", "log_level": ""})
        runtime.apply(s)
        assert os.environ["AUTHELIA_CONFIG_DIR"] == str(tmp_path)
        assert "LOG_LEVEL" not in os.environ


def test_settings_page_saves_and_audits(tmp_path):
    url = f"sqlite:///{(tmp_path / 'u.db').as_posix()}"
    client = TestClient(create_app("a-long-password", url))

    def csrf(path):
        return client.get(path).text.split('name="csrf" value="')[1].split('"')[0]

    client.post("/login", data={"csrf": csrf("/login"), "pw": "a-long-password"})
    r = client.post("/settings/config", data={"csrf": csrf("/settings"),
                                              "log_level": "WARNING"})
    assert r.status_code == 200 and "Configuration saved." in r.text
    with Session(open_database(url)) as s:
        assert [a.action for a in s.scalars(select(AuditLog).order_by(AuditLog.id))] == [
            "login", "config_saved"]


def test_shipped_query_files_are_valid_and_identical():
    default = (ROOT / "queries" / "default.yml").read_text(encoding="utf-8")
    assert default == (ROOT / "config" / "queries.yml").read_text(encoding="utf-8")
    with Session(open_database("sqlite://")) as s:
        assert queries.import_yaml(s, default) == 6
