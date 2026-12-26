# Phase 3: OpenGraph mapper

Code: `app/opengraph/mapper.py`. Run: `python -m app.upload_graph [--dry-run]`.

## Nodes
| Kind | ID |
|---|---|
| Authelia_User | `authelia:<instance>:user:<name>` |
| Authelia_StaleUser + Authelia_User | same ID; disabled user still in a group (red icon) |
| Authelia_Group | `authelia:<instance>:group:<name>` |
| Authelia_Group ("All users") | `authelia:<instance>:all-users:all` (synthetic, enabled users only) |
| Authelia_Application | `authelia:<instance>:app:<domain>` |
| Authelia_Policy | `authelia:<instance>:policy:rule_<n>` |
| Authelia_OIDCClient | `authelia:<instance>:oidc-client:<id>` |

## Edges
- `Authelia_MemberOf`: user -> group.
- `Authelia_CanAccess`: user or group -> application. None for `deny` rules.
  A rule with no subject (including `bypass`) points from "All users".
  `conditional=true` when every matching rule is limited by resources, networks, methods or query.
- `Authelia_ProtectedBy`: policy -> application.

## Known limitations
- Rule order (first match wins) is NOT evaluated: an arrow can exist although an earlier rule blocks it.
- `bypass` means no login at all; "All users" does not show anonymous visitors.
- Rules with multi-part (AND) subjects and `domain_regex` are not mapped (the first is warned, as is the second).
- A non-`deny` default policy is warned about, not mapped.
- No `Authelia_RequiresMFA` edge (see `requires_mfa` on the policy node). No OIDC edges.
- Disabled users keep their group arrows on purpose; filter with `u.disabled = false` for current access.
- BloodHound may change the letter case of IDs and names on import.
