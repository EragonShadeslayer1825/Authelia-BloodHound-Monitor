from app.models.canonical import AccessRule, AutheliaData, User
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph


def graph(rules, default="deny", users=None):
    d = AutheliaData(instance_id="t", default_policy=default,
                     users=users or [User("bob", groups=["dev"])], access_rules=rules)
    p, _ = map_to_opengraph(d)
    validate_opengraph(p)
    return p["graph"]


def of(g, kind):
    return [(e["start"]["value"], e["end"]["value"]) for e in g["edges"] if e["kind"] == kind]


def test_moving_a_rule_keeps_its_id():
    a, b = ["a.x"], ["b.x"]
    one = graph([AccessRule(0, a, "one_factor", []), AccessRule(1, b, "two_factor", [])])
    two = graph([AccessRule(0, b, "two_factor", []), AccessRule(1, a, "one_factor", [])])
    assert set(of(one, "Authelia_ProtectedBy")) == set(of(two, "Authelia_ProtectedBy"))


def test_shadowed_weak_rule_is_not_reported():
    g = graph([AccessRule(0, ["a.x"], "two_factor", []),
               AccessRule(1, ["a.x"], "one_factor", [])])
    assert len(of(g, "Authelia_ProtectedBy")) == 1


def test_disabled_user_has_no_direct_access():
    g = graph([AccessRule(0, ["a.x"], "one_factor", [["user:carol"]])],
              users=[User("carol", disabled=True)])
    assert not of(g, "Authelia_CanAccess")


def test_default_policy_is_mapped():
    g = graph([AccessRule(0, ["a.x"], "two_factor", [["group:dev"]])], "one_factor")
    starts = {s for s, _ in of(g, "Authelia_CanAccess")}
    assert "authelia:t:all-users:all" in starts
    assert len(of(g, "Authelia_ProtectedBy")) == 2
