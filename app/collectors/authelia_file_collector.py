"""File-based Authelia collector.

Collects Authelia users, groups, access rules and OIDC clients
into the canonical data model.

Passwords, password hashes and client secrets are never retained.
"""

import json
from pathlib import Path
from typing import Any

import yaml

from app.models.canonical import (
    AccessRule,
    Application,
    AutheliaData,
    Group,
    OIDCClient,
    Policy,
    User,
)

VALID_POLICIES = {"bypass", "one_factor", "two_factor", "deny"}


# ---------------------------------------------------------
# YAML LOADING
# ---------------------------------------------------------

MAX_YAML_BYTES = 5 * 1024 * 1024  # refuse oversized config files


def _resolve_safe(path: str | Path, allowed_root: str | Path | None) -> Path:
    """Resolve symlinks and ensure the file lives under allowed_root.

    Policy: symlinks are followed, but only if the final target is
    still inside allowed_root. With allowed_root=None no boundary
    is enforced (trusted/local use only).
    """
    resolved = Path(path).resolve()

    if allowed_root is not None:
        root = Path(allowed_root).resolve()
        if not resolved.is_relative_to(root):
            raise ValueError(
                f"Path {Path(path).name!r} is outside the allowed "
                "configuration directory"
            )

    return resolved


def _merge(base: dict, extra: dict) -> dict:
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value
    return base


def _load_yaml(
    path: str | Path,
    allowed_root: str | Path | None = None,
) -> dict[str, Any]:
    if isinstance(path, (list, tuple)):  # several configuration files
        merged: dict[str, Any] = {}
        for one in path:
            _merge(merged, _load_yaml(one, allowed_root))
        return merged
    resolved = _resolve_safe(path, allowed_root)

    try:
        if not resolved.is_file():
            raise ValueError(f"{path} is not a regular file")

        if resolved.stat().st_size > MAX_YAML_BYTES:
            raise ValueError(f"{path} exceeds {MAX_YAML_BYTES} bytes")

        data = yaml.safe_load(
            resolved.read_text(encoding="utf-8")
        ) or {}
    except (OSError, yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to read valid YAML from {path}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Expected a YAML mapping in {path}")

    return data


# ---------------------------------------------------------
# NORMALIZATION HELPERS
# ---------------------------------------------------------

def _as_list(value: Any) -> list:
    if value is None:
        return []

    if isinstance(value, list):
        return value

    return [value]


def _string_list(value: Any, field_name: str) -> list[str]:
    values = _as_list(value)

    if not all(isinstance(item, str) for item in values):
        raise ValueError(f"{field_name} must contain only strings")

    return values


def _normalize_subjects(raw: Any) -> list[list[str]]:
    """Normalize Authelia subject criteria.

    Outer list = OR
    Inner list = AND
    """

    if raw is None:
        return []

    result = []

    for item in _as_list(raw):
        subjects = _as_list(item)

        if not all(isinstance(subject, str) for subject in subjects):
            raise ValueError("Access-rule subjects must be strings")

        result.append(subjects)

    return result


def _normalize_query(raw: Any) -> list[list[dict[str, Any]]]:
    """Normalize Authelia query criteria.

    Outer list = OR
    Inner list = AND
    Each condition is a dictionary.
    """

    if raw is None:
        return []

    result = []

    for group in _as_list(raw):
        conditions = _as_list(group)

        normalized_conditions = []

        for condition in conditions:
            if not isinstance(condition, dict):
                raise ValueError(
                    "Each query condition must be a mapping"
                )

            if not isinstance(condition.get("key"), str):
                raise ValueError(
                    "Each query condition requires a string key"
                )

            normalized_conditions.append(dict(condition))

        result.append(normalized_conditions)

    return result


def _validate_boolean(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean")

    return value


# ---------------------------------------------------------
# USER COLLECTION
# ---------------------------------------------------------

def load_users(
    path: str | Path,
    allowed_root: str | Path | None = None,
) -> list[User]:
    """Read users_database.yml without retaining password hashes."""

    data = _load_yaml(path, allowed_root)

    raw_users = data.get("users") or {}

    if not isinstance(raw_users, dict):
        raise ValueError("'users' must be a YAML mapping")

    users = []

    for username, info in raw_users.items():

        if not isinstance(username, str) or not username.strip():
            raise ValueError("Username must be a non-empty string")

        if not isinstance(info, dict):
            raise ValueError(
                f"User record for {username!r} must be a mapping"
            )

        disabled = info.get("disabled", False)

        if disabled is not None:
            disabled = _validate_boolean(
                disabled,
                f"disabled for user {username!r}"
            )
        else:
            disabled = False

        users.append(
            User(
                username=username,
                display_name=str(info.get("displayname") or ""),
                email=str(info.get("email") or ""),
                groups=_string_list(
                    info.get("groups"),
                    f"groups for user {username!r}",
                ),
                disabled=disabled,
            )
        )

    return users


# ---------------------------------------------------------
# ACCESS CONTROL COLLECTION
# ---------------------------------------------------------

def load_access_rules(
    path: str | Path,
    allowed_root: str | Path | None = None,
) -> tuple[str, list[AccessRule]]:
    """Read access_control and preserve original rule order."""

    data = _load_yaml(path, allowed_root)

    access_control = data.get("access_control") or {}

    if not isinstance(access_control, dict):
        raise ValueError("'access_control' must be a YAML mapping")

    default_policy = access_control.get("default_policy", "deny")

    if not isinstance(default_policy, str):
        raise ValueError("default_policy must be a string")

    if default_policy not in VALID_POLICIES:
        raise ValueError(
            f"Unsupported Authelia default policy: {default_policy}"
        )

    raw_rules = access_control.get("rules") or []

    if not isinstance(raw_rules, list):
        raise ValueError("'access_control.rules' must be a list")

    rules = []

    for index, raw_rule in enumerate(raw_rules):

        if not isinstance(raw_rule, dict):
            raise ValueError(
                f"Access rule at index {index} must be a mapping"
            )

        policy = raw_rule.get("policy")

        if not isinstance(policy, str) or policy not in VALID_POLICIES:
            raise ValueError(
                f"Unsupported policy {policy!r} at rule index {index}"
            )

        domains = _string_list(
            raw_rule.get("domain"),
            f"domain at rule index {index}",
        )

        domain_regex = _string_list(
            raw_rule.get("domain_regex"),
            f"domain_regex at rule index {index}",
        )

        if not domains and not domain_regex:
            raise ValueError(
                f"Rule {index} requires domain or domain_regex"
            )

        resources = _string_list(
            raw_rule.get("resources"),
            f"resources at rule index {index}",
        )

        networks = _string_list(
            raw_rule.get("networks"),
            f"networks at rule index {index}",
        )

        methods = _string_list(
            raw_rule.get("methods"),
            f"methods at rule index {index}",
        )

        subjects = _normalize_subjects(
            raw_rule.get("subject")
        )

        query = _normalize_query(
            raw_rule.get("query")
        )

        rules.append(
            AccessRule(
                index=index,
                domains=domains,
                domain_regex=domain_regex,
                resources=resources,
                networks=networks,
                methods=methods,
                subjects=subjects,
                query=query,
                policy=policy,
            )
        )

    return default_policy, rules


# ---------------------------------------------------------
# OIDC CLIENT COLLECTION
# ---------------------------------------------------------

def load_oidc_clients(
    path: str | Path,
    allowed_root: str | Path | None = None,
) -> list[OIDCClient]:
    """Read configured OIDC clients without retaining client secrets."""

    data = _load_yaml(path, allowed_root)

    identity_providers = data.get("identity_providers") or {}

    if not isinstance(identity_providers, dict):
        raise ValueError("'identity_providers' must be a mapping")

    oidc = identity_providers.get("oidc") or {}

    if not isinstance(oidc, dict):
        raise ValueError("'identity_providers.oidc' must be a mapping")

    raw_clients = oidc.get("clients") or []

    if not isinstance(raw_clients, list):
        raise ValueError("identity_providers.oidc.clients must be a list")

    clients = []

    for index, raw in enumerate(raw_clients):

        if not isinstance(raw, dict):
            raise ValueError(
                f"OIDC client at index {index} must be a mapping"
            )

        client_id = raw.get("client_id")

        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError(
                f"OIDC client at index {index} has invalid client_id"
            )

        name = raw.get("authorization_policy") or "two_factor"
        custom = (oidc.get("authorization_policies") or {}).get(name)
        rules = []
        if name in ("one_factor", "two_factor"):
            default = name
        elif isinstance(custom, dict):
            default = custom.get("default_policy") or "two_factor"
            for rule in custom.get("rules") or []:
                rules.append({"policy": rule.get("policy") or "two_factor",
                              "subjects": _normalize_subjects(rule.get("subject")),
                              "conditional": bool(rule.get("networks"))})
        else:
            default = "unknown"

        clients.append(
            OIDCClient(
                authorization_policy=str(name),
                default_policy=str(default),
                rules=rules,
                client_id=client_id,
                redirect_uris=_string_list(
                    raw.get("redirect_uris"),
                    f"redirect_uris for client {client_id}",
                ),
                scopes=_string_list(
                    raw.get("scopes"),
                    f"scopes for client {client_id}",
                ),
            )
        )

    return clients


def load_auth_settings(
    path: str | Path,
    allowed_root: str | Path | None = None,
) -> tuple[list[str], list[str]]:
    """Backend types and enabled second factors. No settings values are kept.

    TOTP and WebAuthn are on unless disabled; Duo is on only if configured.
    """
    data = _load_yaml(path, allowed_root)
    backend = data.get("authentication_backend") or {}
    backends = [k for k in ("file", "ldap") if isinstance(backend, dict) and k in backend]

    def on(key: str, needed: bool) -> bool:
        section = data.get(key)
        if section is None:
            return not needed
        return not (isinstance(section, dict) and section.get("disable") is True)

    methods = [name for name, key, needed in (
        ("totp", "totp", False), ("webauthn", "webauthn", False),
        ("duo", "duo_api", True)) if on(key, needed)]
    return backends, methods


# ---------------------------------------------------------
# COMPLETE COLLECTION PIPELINE
# ---------------------------------------------------------

def collect_authelia_data(
    configuration_path: str | Path,
    users_database_path: str | Path,
    instance_id: str = "authelia",
    allowed_root: str | Path | None = None,
    source_version: str | None = None,
) -> AutheliaData:
    """Collect Authelia files into the canonical data model."""

    users = load_users(users_database_path, allowed_root)

    default_policy, rules = load_access_rules(
        configuration_path, allowed_root
    )

    oidc_clients = load_oidc_clients(
        configuration_path, allowed_root
    )

    auth_backends, mfa_methods = load_auth_settings(
        configuration_path, allowed_root
    )

    # Collect groups from users and access-rule references.
    group_names = {
        group
        for user in users
        for group in user.groups
    }

    for rule in rules:
        for subject_group in rule.subjects:
            for subject in subject_group:

                if subject.startswith("group:"):
                    group_names.add(
                        subject.split(":", 1)[1]
                    )

    # Only literal configured domains become Application entities.
    # Regex patterns remain attached to their access rules.
    domains = {
        domain
        for rule in rules
        for domain in rule.domains
    }

    policies = [
        Policy(
            name=f"rule_{rule.index}",
            level=rule.policy,
        )
        for rule in rules
    ]

    result = AutheliaData(
        instance_id=instance_id,
        default_policy=default_policy,
        users=users,
        groups=[
            Group(name=name)
            for name in sorted(group_names)
        ],
        applications=[
            Application(domain=domain, is_wildcard="*" in domain)
            for domain in sorted(domains)
        ],
        access_rules=rules,
        policies=policies,
        oidc_clients=oidc_clients,
        auth_backends=auth_backends,
        mfa_methods=mfa_methods,
    )

    result.metadata.source_version = source_version

    result.validate()

    return result


# ---------------------------------------------------------
# JSON EXPORT
# ---------------------------------------------------------

def write_normalized_json(
    data: AutheliaData,
    output_path: str | Path,
) -> None:
    """Write canonical data to normalized JSON."""

    data.validate()

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    temporary_output = output.with_suffix(
        output.suffix + ".tmp"
    )

    temporary_output.write_text(
        json.dumps(
            data.to_dict(),
            indent=2,
            sort_keys=True,
        ) + "\n",
        encoding="utf-8",
    )

    temporary_output.replace(output)