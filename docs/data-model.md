# Canonical Data Model

## Overview
Phase 2 converts Authelia configuration into a normalized JSON representation.
Canonical schema version: 1.0.
Implementation: app/models/canonical.py

## Entities
- User: username, display_name, email, groups, disabled
- Group: name
- Application: domain
- Policy: name, level
- AccessRule: index, domains, domain_regex, policy, subjects, resources, networks, methods, query
- OIDCClient: client_id, redirect_uris, scopes
- CollectionMetadata: source, source_version, collected_at

## Root Object
AutheliaData contains instance_id, default_policy, users, groups,
applications, policies, access_rules, oidc_clients, schema_version
and metadata.

## Relationships
- Users belong to groups.
- Access rules target users or groups.
- Access rules reference policies.
- Applications are derived from literal access-rule domains.
- Groups are derived from user memberships and group-based subjects.

## Access Rules
The collector preserves rule order using the index field.
It retains domains, domain_regex, policy, subjects, resources,
networks, methods and query conditions.
It does not independently evaluate authorization precedence.

## Validation
The model checks required identifiers, supported policies, schema version,
collection source, duplicate entities, rule indexes, valid rule policies,
domain or domain_regex presence, non-negative indexes and user field types.

## Sensitive Data
Passwords, password hashes and OIDC client secrets must not be exported.
Only explicitly supported user and OIDC fields are collected.

## Export
The exporter validates the model and serializes it to JSON.
It creates output directories when required and writes through a temporary file.

## Versioning
Current canonical schema version: 1.0.
