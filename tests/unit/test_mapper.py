import pytest
from app.models.canonical import (AccessRule, AutheliaData, Application, Group, User)
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph


def _data():
    return AutheliaData(
        instance_id="t", default_policy="deny",
        users=[User("alice", groups=["admins"])], groups=[Group("admins")],
        applications=[Application("a.x")],
        access_rules=[
            AccessRule(0, ["a.x"], "two_factor", [["group:admins"]]),
            AccessRule(1, ["b.x"], "deny", [["group:admins"]]),
            AccessRule(2, ["a.x"], "one_factor", [["group:admins", "user:alice"]]),
        ])


def test_mapping_ids_and_edges():
    p, warns = map_to_opengraph(_data())
    validate_opengraph(p)
    kinds = [e["kind"] for e in p["graph"]["edges"]]
    assert kinds.count("Authelia_CanAccess") == 1          # deny + AND skipped
    assert kinds.count("Authelia_ProtectedBy") == 3
    assert any(n["id"] == "authelia:t:user:alice" for n in p["graph"]["nodes"])
    assert len(warns) == 1


def test_validator_rejects_dangling_edge():
    p, _ = map_to_opengraph(_data())
    p["graph"]["edges"][0]["end"]["value"] = "authelia:t:app:nope"
    with pytest.raises(ValueError):
        validate_opengraph(p)
