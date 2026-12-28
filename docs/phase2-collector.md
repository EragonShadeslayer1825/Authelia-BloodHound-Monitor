# Phase 2: Authelia File Collector (usage, canonical fields, limitations)

Verified against: Authelia v4.39.28 lab (real `configuration.yml` + `users_database.yml`),
unit tests (`python -m pytest tests/unit -v`). Official docs checked:
https://www.authelia.com/configuration/security/access-control/ (rule semantics;
schema source read was v4.38, 4.39 assumed identical, not confirmed).

## Usage

```powershell
python -m app.export_normalized --help
python -m app.export_normalized `
  --config lab/authelia/config/configuration.yml `
  --users-database lab/authelia/config/users_database.yml `
  --instance-id authelia-lab --source-version 4.39.28 `
  --output output/normalized-real.json
```

- `--allowed-root` (default: folder of `--config`): both input files must resolve
  inside it. `..` and symlinks are resolved first; escapes are rejected.
  Symlinks that stay inside the root are allowed. Files over 5 MB are rejected.
- `--source-version` is caller-supplied (config files do not contain the version).
  If omitted, `metadata.source_version` is `null`.
- Exit code 0 on success, 1 on failure (message on stderr).
- Defaults point at `tests/fixtures` and are development-only.

## Canonical fields (schema_version 1.0)

| Entity | Fields | Source |
|---|---|---|
| root | `schema_version`, `instance_id`, `default_policy`, `metadata{source, source_version, collected_at}` | CLI / `access_control.default_policy` |
| User | `username`, `display_name`, `email`, `groups`, `disabled` | `users_database.yml` (`displayname`, `email`, `groups`, `disabled`) |
| Group | `name` | user memberships + `group:` subjects in rules |
| Application | `domain`, `is_wildcard` | literal `domain` values of rules |
| AccessRule | `index`, `domains`, `domain_regex`, `resources`, `networks`, `methods`, `subjects`, `query`, `policy` | `access_control.rules[]` |
| Policy | `name` (`rule_N`), `level` | derived from each rule's `policy` |
| OIDCClient | `client_id`, `redirect_uris`, `scopes`, `authorization_policy`, `default_policy`, `rules` | `identity_providers.oidc` |

Rule semantics preserved: rule order (`index`); `subjects` = outer list OR, inner list AND;
`query` = outer OR, inner AND (operators: equal, not equal, present, absent, pattern, not pattern).
A rule needs `domain` or `domain_regex` (matches Authelia schema).

## Excluded on purpose (never collected)

Password hashes, OIDC `client_secret`, session/JWT/storage secrets, signing keys.
Tests use unique fake secrets and assert they never appear in output.

## Determinism

Users keep file order; groups and applications are sorted; rules keep source order;
JSON keys are sorted. Two runs on identical input differ only in `metadata.collected_at`.

## Known limitations

- Wildcard domains (`*.x`) are kept as one Application with `is_wildcard=true`; they are a
  pattern, not a verified host. `domain_regex` is matched only against domains named elsewhere in the rules.
- The collector does not evaluate access; the mapper applies rule precedence, regex matching and
  the default policy. Conditional rules are marked, not evaluated.
- `two_factor` is a policy requirement; user MFA enrollment is NOT known.
- `rule_N` Policy entities are a placeholder; Phase 3 decides whether policy is a node or a property.
- OIDC: `client_id`, `redirect_uris`, `scopes` and authorization policies are collected.
- Only backend types and the second factors enabled in configuration are modelled.
- Group nesting is not modelled (groups are flat in the file backend).
- Newer subject forms (e.g. OIDC-client subjects) are stored as strings, not interpreted.
- Authelia 4.39 source was not read directly; rule keys were checked against v4.38 schema
  and the current public docs.
- Symlink-escape test is skipped on systems that disallow symlinks (needs Windows Developer Mode).
