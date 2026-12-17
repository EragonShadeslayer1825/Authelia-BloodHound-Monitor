import pytest

from app.collectors.authelia_file_collector import (
    load_access_rules,
    load_users,
)


def test_extended_access_rule_fields(tmp_path):
    config = tmp_path / "config.yml"

    config.write_text("""
access_control:
  default_policy: deny
  rules:
    - domain_regex: '^app-[0-9]+\\.lab\\.local$'
      policy: two_factor
      resources:
        - '^/admin/.*$'
      networks:
        - '192.168.1.0/24'
      methods:
        - GET
        - POST
      query:
        - - operator: present
            key: secure
          - operator: absent
            key: insecure
        - - operator: pattern
            key: token
            value: '^[a-z]+$'
      subject:
        - group:admins
        - user:alice
""", encoding="utf-8")

    default_policy, rules = load_access_rules(config)

    assert default_policy == "deny"
    assert len(rules) == 1

    rule = rules[0]

    assert rule.domain_regex == [r'^app-[0-9]+\.lab\.local$']
    assert rule.resources == ["^/admin/.*$"]
    assert rule.networks == ["192.168.1.0/24"]
    assert rule.methods == ["GET", "POST"]

    assert rule.subjects == [
        ["group:admins"],
        ["user:alice"],
    ]

    assert len(rule.query) == 2
    assert rule.query[0][0]["operator"] == "present"
    assert rule.query[0][1]["operator"] == "absent"
    assert rule.query[1][0]["key"] == "token"


def test_invalid_disabled_string_rejected(tmp_path):
    users_file = tmp_path / "users.yml"

    users_file.write_text("""
users:
  alice:
    displayname: Alice
    disabled: "false"
""", encoding="utf-8")

    with pytest.raises(ValueError):
        load_users(users_file)


def test_invalid_query_condition_rejected(tmp_path):
    config = tmp_path / "config.yml"

    config.write_text("""
access_control:
  default_policy: deny
  rules:
    - domain: app.lab.local
      policy: one_factor
      query:
        - - invalid_condition
""", encoding="utf-8")

    with pytest.raises(ValueError):
        load_access_rules(config)


def test_domain_regex_without_domain(tmp_path):
    config = tmp_path / "config.yml"

    config.write_text("""
access_control:
  default_policy: deny
  rules:
    - domain_regex: '^app\\.lab\\.local$'
      policy: one_factor
""", encoding="utf-8")

    _, rules = load_access_rules(config)

    assert rules[0].domains == []
    assert rules[0].domain_regex == [r'^app\.lab\.local$']