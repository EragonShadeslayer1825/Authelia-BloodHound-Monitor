from app.models.canonical import AccessRule, Application, AutheliaData, User
from app.opengraph.mapper import map_to_opengraph


def graph(rules, default="deny", users=None):
    data = AutheliaData("t", default, users=users or [User("a")],
                        applications=[Application("x.io")], access_rules=rules)
    return map_to_opengraph(data)[0]["graph"]


def rule(i, policy, subjects=()):
    return AccessRule(i, ["x.io"], policy, list(subjects))


def edges(g, kind):
    return [e for e in g["edges"] if e["kind"] == kind]


def test_id_ignores_position():
    ids = lambda i: {n["id"] for n in graph([rule(i, "two_factor")])["nodes"]}
    assert ids(0) == ids(5)


def test_shadowed_rule_is_not_without_mfa():
    g = graph([rule(0, "two_factor"), rule(1, "one_factor")])
    assert len(edges(g, "Authelia_ProtectedBy")) == 1


def test_disabled_user_has_no_direct_access():
    g = graph([rule(0, "one_factor", [["user:a"]])], users=[User("a", disabled=True)])
    assert not edges(g, "Authelia_CanAccess")


def test_default_policy_mapped():
    g = graph([rule(0, "two_factor", [["user:b"]])], default="one_factor")
    assert "one_factor" in [e["properties"]["policy"] for e in edges(g, "Authelia_CanAccess")]
