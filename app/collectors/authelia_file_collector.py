from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class User:
    username: str
    display_name: str
    email: str
    groups: list[str]
    disabled: bool


def load_users(path: str | Path) -> list[User]:
    """Read Authelia's users_database.yml. Passwords are never read."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    users = []
    for username, info in (data.get("users") or {}).items():
        info = info or {}
        users.append(
            User(
                username=str(username),
                display_name=info.get("displayname", ""),
                email=info.get("email", ""),
                groups=list(info.get("groups") or []),
                disabled=bool(info.get("disabled", False)),
            )
        )
    return users

@dataclass
class AccessRule:
    index: int               # position in the list: Authelia checks rules in order
    domains: list[str]
    policy: str              # bypass, one_factor, two_factor or deny
    subjects: list[list[str]]  # e.g. [["group:dev"]]; empty list = applies to everyone


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _normalize_subjects(raw) -> list[list[str]]:
    """Authelia allows a string, a list, or a list of lists. Make it a list of lists."""
    result = []
    for item in _as_list(raw):
        result.append([str(s) for s in _as_list(item)])
    return result


def load_access_rules(path: str | Path) -> tuple[str, list[AccessRule]]:
    """Read access_control from configuration.yml. Returns (default_policy, rules)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    ac = data.get("access_control") or {}
    rules = []
    for i, rule in enumerate(ac.get("rules") or []):
        rules.append(
            AccessRule(
                index=i,
                domains=[str(d) for d in _as_list(rule.get("domain"))],
                policy=str(rule.get("policy", "")),
                subjects=_normalize_subjects(rule.get("subject")),
            )
        )
    return str(ac.get("default_policy", "deny")), rules