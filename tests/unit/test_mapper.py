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
    assert kinds.count("Authelia_ProtectedBy") == 2  # shadowed rule dropped
    assert any(n["id"] == "authelia:t:user:alice" for n in p["graph"]["nodes"])
    assert not warns  # the AND rule is shadowed, so nothing is skipped


def test_validator_rejects_dangling_edge():
    p, _ = map_to_opengraph(_data())
    p["graph"]["edges"][0]["end"]["value"] = "authelia:t:app:nope"
    with pytest.raises(ValueError):
        validate_opengraph(p)


def _map(rules, users=None):
    d = AutheliaData(instance_id="t", default_policy="deny",
                     users=users or [User("alice"), User("carol", disabled=True)],
                     applications=[Application("a.x")], access_rules=rules)
    p, _ = map_to_opengraph(d)
    validate_opengraph(p)
    return p["graph"]["edges"]


def test_rule_naming_nobody_uses_all_users_group():
    edges = _map([AccessRule(0, ["a.x"], "one_factor", [])])
    members = [e["start"]["value"] for e in edges if e["kind"] == "Authelia_MemberOf"]
    assert members == ["authelia:t:user:alice"]  # disabled carol excluded
    access = [e for e in edges if e["kind"] == "Authelia_CanAccess"]
    assert access[0]["start"]["value"] == "authelia:t:all-users:all"


def test_deny_naming_nobody_gives_no_access():
    edges = _map([AccessRule(0, ["a.x"], "deny", [])])
    assert not [e for e in edges if e["kind"] == "Authelia_CanAccess"]


def test_conditional_flag_and_merge():
    lan = AccessRule(0, ["a.x"], "one_factor", [["group:dev"]], networks=["10.0.0.0/8"])
    plain = AccessRule(1, ["a.x"], "two_factor", [["group:dev"]])
    one = [e for e in _map([lan]) if e["kind"] == "Authelia_CanAccess"]
    assert one[0]["properties"]["conditional"] is True
    both = [e for e in _map([lan, plain]) if e["kind"] == "Authelia_CanAccess"]
    assert len(both) == 1
    assert both[0]["properties"]["conditional"] is False
    assert both[0]["properties"]["rule_indexes"] == [0, 1]


def test_disabled_user_in_group_is_marked_stale():
    d = AutheliaData(instance_id="t", default_policy="deny",
                     users=[User("carol", groups=["dev"], disabled=True),
                            User("dan", disabled=True)],
                     groups=[Group("dev")])
    p, _ = map_to_opengraph(d)
    validate_opengraph(p)
    kinds = {n["properties"]["name"]: n["kinds"] for n in p["graph"]["nodes"]}
    assert kinds["carol"] == ["Authelia_StaleUser", "Authelia_User"]
    assert kinds["dan"] == ["Authelia_User"]


def test_same_input_gives_same_graph():
    d = _data()
    assert map_to_opengraph(d) == map_to_opengraph(d)


def test_two_instances_never_share_ids():
    a, b = _data(), _data()
    a.instance_id, b.instance_id = "one", "two"
    ids = [{n["id"] for n in map_to_opengraph(x)[0]["graph"]["nodes"]} for x in (a, b)]
    assert not ids[0] & ids[1]


def _access(rules, users):
    d = AutheliaData(instance_id="t", default_policy="deny", users=users,
                     applications=[Application("a.x")], access_rules=rules)
    p, _ = map_to_opengraph(d)
    validate_opengraph(p)
    return {e["start"]["value"].split(":", 2)[2]: e["properties"]
            for e in p["graph"]["edges"] if e["kind"] == "Authelia_CanAccess"}


def _rule(i, policy, *subjects, domain="a.x", **kw):
    return AccessRule(i, [domain], policy, [[s] for s in subjects], **kw)


BOB_EVE = [User("bob", groups=["dev"]), User("eve", groups=["dev", "interns"])]


def test_earlier_deny_beats_later_allow():
    rules = [_rule(0, "deny", "group:dev"), _rule(1, "one_factor", "group:dev")]
    assert _access(rules, BOB_EVE) == {}


def test_allow_before_deny_still_grants():
    rules = [_rule(0, "one_factor", "group:dev"), _rule(1, "deny", "group:dev")]
    assert set(_access(rules, BOB_EVE)) == {"group:dev"}


def test_partial_deny_gives_arrows_only_to_unblocked_members():
    rules = [_rule(0, "deny", "group:interns"), _rule(1, "one_factor", "group:dev")]
    assert set(_access(rules, BOB_EVE)) == {"user:bob"}


def test_partial_deny_on_rule_naming_nobody():
    rules = [_rule(0, "deny", "user:eve"), _rule(1, "one_factor")]
    assert set(_access(rules, BOB_EVE)) == {"user:bob"}


def test_wildcard_deny_blocks_literal_domain():
    rules = [_rule(0, "deny", domain="*.x"), _rule(1, "one_factor", "group:dev")]
    assert _access(rules, BOB_EVE) == {}


def test_limited_deny_marks_access_conditional():
    rules = [_rule(0, "deny", "group:dev", networks=["10.0.0.0/8"]),
             _rule(1, "one_factor", "group:dev")]
    assert _access(rules, BOB_EVE)["group:dev"]["conditional"] is True
