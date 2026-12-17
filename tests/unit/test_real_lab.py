"""Runs the collector on the real lab files (skipped if absent)."""
import json
from pathlib import Path

import pytest

from app.collectors.authelia_file_collector import collect_authelia_data

LAB = Path(__file__).resolve().parents[2] / "lab" / "authelia" / "config"
pytestmark = pytest.mark.skipif(not (LAB / "configuration.yml").exists(),
                                reason="lab files not present")


def _collect():
    return collect_authelia_data(LAB / "configuration.yml", LAB / "users_database.yml",
                                 "authelia-lab", LAB, "4.39.28")


def test_real_lab_counts_and_semantics():
    d = _collect()
    assert {u.username for u in d.users} == {"alice", "bob", "carol"}
    assert next(u for u in d.users if u.username == "carol").disabled is True
    assert d.default_policy == "deny"
    assert [r.policy for r in d.access_rules] == ["bypass", "one_factor", "one_factor", "two_factor"]
    assert d.metadata.source_version == "4.39.28"
    assert d.oidc_clients == []


def test_real_lab_no_secrets_in_output():
    blob = json.dumps(_collect().to_dict())
    for bad in ("argon2", "jwt_secret", "encryption_key", "password", "secret"):
        assert bad not in blob.lower()


def test_real_lab_deterministic():
    a, b = _collect().to_dict(), _collect().to_dict()
    a["metadata"].pop("collected_at"); b["metadata"].pop("collected_at")
    assert a == b
