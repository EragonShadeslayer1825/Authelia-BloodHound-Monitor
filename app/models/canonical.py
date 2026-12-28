"""Canonical Authelia data structures used between collection and graph mapping.

This module defines the normalized representation shared by the collector,
validators, JSON exporter, and future BloodHound OpenGraph mapper.

Security:
- Passwords and password hashes are never represented.
- OIDC client secrets are never represented.
- Source configuration credentials must not be copied into this model.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


SCHEMA_VERSION = "1.0"


@dataclass
class User:
    """An Authelia local identity."""

    username: str
    display_name: str = ""
    email: str = ""
    groups: list[str] = field(default_factory=list)
    disabled: bool = False


@dataclass
class Group:
    """An Authelia user group."""

    name: str


@dataclass
class Application:
    """An application identified by a configured domain.

    is_wildcard is True when the literal domain contains '*'
    (e.g. '*.lab.local'). Such an entry is a pattern covering many
    hosts, not a single verified application.
    """

    domain: str
    is_wildcard: bool = False


@dataclass
class Policy:
    """An authentication policy associated with an access rule."""

    name: str
    level: str


@dataclass
class AccessRule:
    """A complete normalized Authelia access-control rule.

    Rule order is significant: Authelia applies the first matching rule.

    Query structure:
        Outer list = OR
        Inner list = AND
        Each dictionary represents one query condition.
    """

    index: int
    domains: list[str]
    policy: str
    subjects: list[list[str]]

    domain_regex: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)
    query: list[list[dict[str, Any]]] = field(default_factory=list)


@dataclass
class OIDCClient:
    """Non-secret information about an Authelia OIDC client."""

    client_id: str
    redirect_uris: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    authorization_policy: str = "two_factor"
    default_policy: str = "two_factor"  # used when no rule matches
    rules: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class CollectionMetadata:
    """Information about when and from which source data was collected."""

    source: str = "authelia"
    source_version: str | None = None
    collected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass
class AutheliaData:
    """Complete canonical representation of an Authelia instance."""

    instance_id: str
    default_policy: str

    users: list[User] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    applications: list[Application] = field(default_factory=list)
    access_rules: list[AccessRule] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    oidc_clients: list[OIDCClient] = field(default_factory=list)

    auth_backends: list[str] = field(default_factory=list)  # "file" / "ldap"
    mfa_methods: list[str] = field(default_factory=list)  # enabled in config

    schema_version: str = SCHEMA_VERSION
    metadata: CollectionMetadata = field(
        default_factory=CollectionMetadata
    )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""

        return asdict(self)

    def validate(self) -> None:
        """Validate basic canonical model invariants.

        Detailed source-specific validation belongs in the collector.
        """

        if not self.instance_id.strip():
            raise ValueError("instance_id cannot be empty")

        if self.default_policy not in {
            "bypass",
            "one_factor",
            "two_factor",
            "deny",
        }:
            raise ValueError(
                f"Invalid default policy: {self.default_policy!r}"
            )

        if not self.schema_version.strip():
            raise ValueError("schema_version cannot be empty")

        if self.metadata.source != "authelia":
            raise ValueError(
                f"Unsupported source: {self.metadata.source!r}"
            )

        usernames = [user.username for user in self.users]
        if len(usernames) != len(set(usernames)):
            raise ValueError("Duplicate usernames found")

        group_names = [group.name for group in self.groups]
        if len(group_names) != len(set(group_names)):
            raise ValueError("Duplicate group names found")

        domains = [app.domain for app in self.applications]
        if len(domains) != len(set(domains)):
            raise ValueError("Duplicate application domains found")

        rule_indexes = [rule.index for rule in self.access_rules]
        if len(rule_indexes) != len(set(rule_indexes)):
            raise ValueError("Duplicate access-rule indexes found")

        for rule in self.access_rules:
            if rule.policy not in {
                "bypass",
                "one_factor",
                "two_factor",
                "deny",
            }:
                raise ValueError(
                    f"Invalid policy in access rule {rule.index}"
                )

            if not rule.domains and not rule.domain_regex:
                raise ValueError(
                    f"Access rule {rule.index} requires domain "
                    "or domain_regex"
                )

            if rule.index < 0:
                raise ValueError("Access-rule index cannot be negative")

        for user in self.users:
            if not user.username.strip():
                raise ValueError("Username cannot be empty")

            if not isinstance(user.disabled, bool):
                raise ValueError(
                    f"User {user.username!r} has invalid disabled value"
                )