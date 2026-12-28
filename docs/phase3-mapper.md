# OpenGraph mapper

Code: `app/opengraph/mapper.py`. Run: `python -m app.upload_graph [--dry-run]`.
IDs are `authelia:<instance>:<type>:<key>`.

## Nodes
| Kind | type:key |
|---|---|
| Authelia_User (+ Authelia_StaleUser if disabled and in a group) | `user:<name>` |
| Authelia_Group (has `app_count`) | `group:<name>` |
| Authelia_Group "All users" (synthetic) | `all-users:all` |
| Authelia_Application (may have `sensitivity`) | `app:<domain>` |
| Authelia_Policy (`level`, `requires_mfa`) | `policy:<hash of what it matches>` or `policy:default` |
| Authelia_MFAMethod | `mfa:<method>` |
| Authelia_AuthBackend | `auth-backend:<type>` |
| Authelia_OIDCClient | `oidc-client:<id>` |
| Authelia_RedirectURI | `redirect-uri:<uri>` |
| Authelia_Scope | `scope:<name>` |

## Edges
| Kind | From -> to |
|---|---|
| Authelia_MemberOf | User -> Group |
| Authelia_CanAccess | User or Group -> Application |
| Authelia_ProtectedBy | Policy -> Application (only rules that take effect) |
| Authelia_AppliesTo | Policy -> User, Group, Application |
| Authelia_RequiresMFA | Policy -> MFAMethod |
| Authelia_HasRedirectURI | OIDCClient -> RedirectURI |
| Authelia_CanRequestScope | OIDCClient -> Scope |

Earlier rules win: deny and shadowing are taken into account, and a non-deny
default policy is mapped.

## Limitations
- Networks, methods, resources and query conditions mark access as conditional; they are not evaluated.
- AND subjects grant access to users who satisfy every part; `domain_regex` applies only to domains named in other rules.
- `bypass` allows anonymous visitors, which "All users" does not show.
