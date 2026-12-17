from app.collectors.authelia_file_collector import load_access_rules

FIXTURE = "tests/fixtures/configuration.yml"


def test_default_policy_and_count():
    default, rules = load_access_rules(FIXTURE)
    assert default == "deny"
    assert len(rules) == 4


def test_rule_details():
    _, rules = load_access_rules(FIXTURE)
    assert rules[0].domains == ["public.lab.local"]
    assert rules[0].subjects == []          # no subject = everyone
    assert rules[3].policy == "two_factor"
    assert rules[3].subjects == [["group:admins"]]