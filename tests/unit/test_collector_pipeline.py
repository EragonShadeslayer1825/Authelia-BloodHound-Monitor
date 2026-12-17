import json
from pathlib import Path

from app.collectors.authelia_file_collector import (
    collect_authelia_data, write_normalized_json,
)

FIXTURES = Path("tests/fixtures")


def test_collects_canonical_model():
    data = collect_authelia_data(
        FIXTURES / "configuration.yml",
        FIXTURES / "users_database.yml",
        instance_id="test-lab",
    )
    assert data.instance_id == "test-lab"
    assert data.default_policy == "deny"
    assert [u.username for u in data.users] == ["alice", "bob", "carol"]
    assert {g.name for g in data.groups} == {"admins", "dev"}
    assert {a.domain for a in data.applications} == {
        "public.lab.local", "app1.lab.local", "app2.lab.local", "admin.lab.local"
    }
    assert [r.index for r in data.access_rules] == [0, 1, 2, 3]
    assert data.oidc_clients == []


def test_normalized_json_does_not_contain_passwords(tmp_path):
    data = collect_authelia_data(
        FIXTURES / "configuration.yml",
        FIXTURES / "users_database.yml",
    )
    output = tmp_path / "normalized.json"
    write_normalized_json(data, output)
    raw = output.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    assert "password" not in raw.lower()
    assert len(parsed["users"]) == 3
