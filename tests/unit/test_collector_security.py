import json
import pytest

from app.collectors.authelia_file_collector import (
    load_users,
    load_access_rules,
    load_oidc_clients,
    collect_authelia_data,
    write_normalized_json,
)


def test_invalid_yaml_rejected(tmp_path):
    path = tmp_path / "invalid.yml"
    path.write_text("users: [unclosed", encoding="utf-8")

    with pytest.raises(ValueError):
        load_users(path)


def test_non_mapping_yaml_rejected(tmp_path):
    path = tmp_path / "invalid.yml"
    path.write_text("- alice\n- bob", encoding="utf-8")

    with pytest.raises(ValueError):
        load_users(path)


def test_invalid_user_record_rejected(tmp_path):
    path = tmp_path / "users.yml"
    path.write_text("""
users:
  alice: "not-a-mapping"
""", encoding="utf-8")

    with pytest.raises(ValueError):
        load_users(path)


def test_invalid_access_rule_rejected(tmp_path):
    path = tmp_path / "config.yml"
    path.write_text("""
access_control:
  default_policy: deny
  rules:
    - domain: app.lab.local
      policy: invalid_policy
""", encoding="utf-8")

    with pytest.raises(ValueError):
        load_access_rules(path)


def test_invalid_oidc_structure_rejected(tmp_path):
    path = tmp_path / "config.yml"
    path.write_text("""
identity_providers:
  oidc:
    clients: invalid
""", encoding="utf-8")

    with pytest.raises(ValueError):
        load_oidc_clients(path)


def test_oidc_client_secret_never_exported(tmp_path):
    config = tmp_path / "config.yml"
    users = tmp_path / "users.yml"

    config.write_text("""
access_control:
  default_policy: deny
  rules:
    - domain: app.lab.local
      policy: one_factor

identity_providers:
  oidc:
    clients:
      - client_id: test-client
        client_secret: SUPER_SECRET_VALUE
        redirect_uris:
          - https://app.lab.local/callback
        scopes:
          - openid
          - profile
""", encoding="utf-8")

    users.write_text("""
users:
  alice:
    displayname: Alice
    password: SUPER_PASSWORD_VALUE
    groups:
      - admins
""", encoding="utf-8")

    data = collect_authelia_data(config, users)
    output = tmp_path / "output" / "normalized.json"

    write_normalized_json(data, output)

    exported = output.read_text(encoding="utf-8")

    assert "SUPER_SECRET_VALUE" not in exported
    assert "SUPER_PASSWORD_VALUE" not in exported

    parsed = json.loads(exported)

    assert parsed["oidc_clients"][0]["client_id"] == "test-client"
    assert "client_secret" not in parsed["oidc_clients"][0]


def test_missing_input_file_rejected(tmp_path):
    path = tmp_path / "missing.yml"

    with pytest.raises(ValueError):
        load_users(path)


def test_export_creates_missing_directory(tmp_path):
    from app.collectors.authelia_file_collector import collect_authelia_data

    config = tmp_path / "config.yml"
    users = tmp_path / "users.yml"

    config.write_text("""
access_control:
  default_policy: deny
  rules: []
""", encoding="utf-8")

    users.write_text("users: {}", encoding="utf-8")

    data = collect_authelia_data(config, users)

    output = tmp_path / "new" / "nested" / "normalized.json"
    write_normalized_json(data, output)

    assert output.exists()
    assert json.loads(output.read_text(encoding="utf-8"))["users"] == []