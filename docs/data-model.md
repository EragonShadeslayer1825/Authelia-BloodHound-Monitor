# Canonical data model

Code: `app/models/canonical.py`.

| Entity | Fields |
|---|---|
| User | username, display_name, email, groups, disabled |
| Group | name |
| Application | domain, is_wildcard |
| Policy | name, level (bypass, one_factor, two_factor, deny) |
| AccessRule | index, domains, policy, subjects (outer OR, inner AND), domain_regex, resources, networks, methods, query |
| OIDCClient | client_id, redirect_uris, scopes, authorization_policy, default_policy, rules |

The root object (`AutheliaData`) holds the instance ID, default policy, schema
version, collection metadata, `auth_backends` (file, ldap) and `mfa_methods`
(second factors enabled in configuration, not what a user enrolled).

Relationships are derived by the mapper; there is no separate Relationship model.
Password hashes, client secrets and backend settings are not stored.
Graph shape: see [phase3-mapper.md](phase3-mapper.md).
