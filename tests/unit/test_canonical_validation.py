import pytest

from app.models.canonical import (
    AccessRule,
    Application,
    AutheliaData,
    Group,
    User,
)


def make_valid_data():
    return AutheliaData(
        instance_id="authelia-lab",
        default_policy="deny",
        users=[User(username="alice", groups=["admins"])],
        groups=[Group(name="admins")],
        applications=[Application(domain="admin.lab.local")],
        access_rules=[
            AccessRule(
                index=0,
                domains=["admin.lab.local"],
                policy="two_factor",
                subjects=[["group:admins"]],
            )
        ],
    )


def test_valid_model_passes():
    data = make_valid_data()
    data.validate()


def test_empty_instance_id_rejected():
    data = make_valid_data()
    data.instance_id = ""

    with pytest.raises(ValueError):
        data.validate()


def test_invalid_default_policy_rejected():
    data = make_valid_data()
    data.default_policy = "invalid"

    with pytest.raises(ValueError):
        data.validate()


def test_duplicate_usernames_rejected():
    data = make_valid_data()
    data.users.append(User(username="alice"))

    with pytest.raises(ValueError, match="Duplicate usernames"):
        data.validate()


def test_duplicate_groups_rejected():
    data = make_valid_data()
    data.groups.append(Group(name="admins"))

    with pytest.raises(ValueError, match="Duplicate group names"):
        data.validate()


def test_duplicate_applications_rejected():
    data = make_valid_data()
    data.applications.append(
        Application(domain="admin.lab.local")
    )

    with pytest.raises(ValueError, match="Duplicate application"):
        data.validate()


def test_duplicate_rule_indexes_rejected():
    data = make_valid_data()
    data.access_rules.append(
        AccessRule(
            index=0,
            domains=["app.lab.local"],
            policy="one_factor",
            subjects=[],
        )
    )

    with pytest.raises(ValueError, match="Duplicate access-rule"):
        data.validate()


def test_rule_without_domain_rejected():
    data = make_valid_data()
    data.access_rules[0].domains = []

    with pytest.raises(ValueError, match="requires domain"):
        data.validate()


def test_invalid_user_disabled_type_rejected():
    data = make_valid_data()
    data.users[0].disabled = "false"

    with pytest.raises(ValueError, match="invalid disabled"):
        data.validate()


def test_negative_rule_index_rejected():
    data = make_valid_data()
    data.access_rules[0].index = -1

    with pytest.raises(ValueError, match="negative"):
        data.validate()