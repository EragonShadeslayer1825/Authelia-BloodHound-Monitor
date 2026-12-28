"""Map canonical AutheliaData -> BloodHound OpenGraph JSON (deterministic IDs)."""
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from app.models.canonical import AccessRule, AutheliaData

MFA_LEVELS = {"two_factor"}


def _nid(inst: str, kind: str, key: str) -> str:
    return f"authelia:{inst}:{kind}:{key}"


CONDITIONS = ("resources", "networks", "methods", "query")


def _covers_domain(rule, domain: str) -> bool:
    for d in rule.domains:
        if d == domain or (d.startswith("*.") and domain.endswith(d[1:])):
            return True
    for pattern in rule.domain_regex:
        try:
            if re.search(pattern, domain):
                return True
        except re.error:
            return True  # cannot evaluate: assume it may block
    return False


def _regex_hit(rule, domain: str) -> bool:
    """True only when certain: named groups such as (?P<User>) depend on the visitor."""
    if "*" in domain:
        return False
    for pattern in rule.domain_regex:
        try:
            if "(?P<" not in pattern and re.search(pattern, domain):
                return True
        except re.error:
            pass
    return False


def _regex_matches(pattern: str, domains: list[str]) -> list[str]:
    try:
        return [d for d in domains if "*" not in d and re.search(pattern, d)]
    except re.error:
        return []


def _literal_covers(rule, domain: str) -> bool:
    return _regex_hit(rule, domain) or any(d == domain or (d.startswith("*.") and domain.endswith(d[1:]))
               for d in rule.domains)


def _shadowed(rules, rule, domain: str) -> bool:
    """True if an earlier unconditional rule always matches first."""
    for r in rules:
        if (r.index >= rule.index or any(getattr(r, c) for c in CONDITIONS)
                or not _literal_covers(r, domain)):
            continue
        if not r.subjects or (rule.subjects and all(
                any(set(b) <= set(a) for b in r.subjects) for a in rule.subjects)):
            return True
    return False


def policy_key(rule) -> str:
    """ID from what the rule matches, so moving a rule keeps its ID."""
    match = [sorted(rule.domains), sorted(rule.domain_regex), sorted(rule.resources),
             sorted(rule.networks), sorted(rule.methods),
             sorted(sorted(a) for a in rule.subjects), rule.query]
    return hashlib.sha256(json.dumps(match, sort_keys=True, default=str)
                          .encode()).hexdigest()[:12]


def _matches(rule, name: str, groups: list[str]) -> bool:
    """Does the rule's subject list (outer OR, inner AND) match this user?"""
    have = {f"user:{name}"} | {f"group:{g}" for g in groups}
    return not rule.subjects or any(set(a) <= have for a in rule.subjects)


def map_to_opengraph(data: AutheliaData, sensitive: set[str] | frozenset = frozenset()) -> tuple[dict[str, Any], list[str]]:
    """Return (opengraph_payload, warnings)."""
    data.validate()
    inst, ts = data.instance_id, data.metadata.collected_at
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    warnings: list[str] = []
    user_groups = {u.username: u.groups for u in data.users}
    disabled = {u.username for u in data.users if u.disabled}

    def node(kind: str, key: str, label: str, **props) -> str:
        nid = _nid(inst, {"Authelia_User": "user", "Authelia_Group": "group",
                          "Authelia_Application": "app", "Authelia_Policy": "policy",
                          "Authelia_OIDCClient": "oidc-client",
                          "Authelia_RedirectURI": "redirect-uri",
                          "Authelia_Scope": "scope", "Authelia_MFAMethod": "mfa",
                          "Authelia_AuthBackend": "auth-backend"}[kind], key)
        if nid not in nodes:
            nodes[nid] = {"id": nid, "kinds": [kind], "properties": {
                "name": label, "source": "authelia", "instance": inst,
                "collected_at": ts, **props}}
        return nid

    def edge(kind: str, s: str, e: str, **props) -> None:
        # One arrow per (kind, start, end): BloodHound would merge repeats.
        edges.setdefault((kind, s, e), {
            "kind": kind,
            "start": {"value": s, "match_by": "id"},
            "end": {"value": e, "match_by": "id"},
            **({"properties": props} if props else {})})

    def grant(kind: str, name: str, domain: str, rule, conditions) -> None:
        """Add CanAccess unless an earlier deny rule wins (first match wins).

        kind is "user", "group" or "all". If a deny blocks only some members
        of a group, the others get their own arrow and the group gets none.
        """
        denies = [r for r in data.access_rules
                  if r.index < rule.index and r.policy == "deny"
                  and _covers_domain(r, domain)]
        # A limited deny blocks only some requests: mark, do not remove.
        hard = [r for r in denies if not any(getattr(r, c) for c in CONDITIONS)
                and _literal_covers(r, domain)]
        if len(hard) < len(denies):
            conditions = conditions + ["earlier_deny"]
        aid = _nid(inst, "app", domain)

        if kind == "user":
            groups = user_groups.get(name, [])
            if name not in disabled and not any(_matches(r, name, groups) for r in hard):
                access(node("Authelia_User", name, name), aid, rule, conditions)
            return

        # Does a deny cover the whole group (or everybody)?
        if any(not r.subjects or (kind == "group" and [f"group:{name}"] in r.subjects)
               for r in hard):
            return
        members = [u for u in data.users
                   if not u.disabled and (kind == "all" or name in u.groups)]
        allowed = [u for u in members
                   if not any(_matches(r, u.username, u.groups) for r in hard)]
        if len(allowed) == len(members):
            sid = all_users() if kind == "all" else node("Authelia_Group", name, name)
            access(sid, aid, rule, conditions)
            return
        for u in allowed:
            access(node("Authelia_User", u.username, u.username), aid, rule,
                   conditions)

    def access(sid: str, aid: str, rule, conditions: list[str]) -> None:
        key = ("Authelia_CanAccess", sid, aid)
        if key not in edges:
            # First rule wins for "policy", as rules are in Authelia order.
            edge("Authelia_CanAccess", sid, aid, policy=rule.policy,
                 rule_index=rule.index, rule_indexes=[rule.index],
                 conditional=bool(conditions),
                 **({"conditions": conditions} if conditions else {}))
            return
        p = edges[key]["properties"]
        p["rule_indexes"].append(rule.index)
        if not conditions:  # any unconditional rule makes the arrow unconditional
            p["conditional"] = False
            p.pop("conditions", None)

    def all_users() -> str:
        """Synthetic group: every enabled user (for rules that name nobody)."""
        nid = f"authelia:{inst}:all-users:all"
        if nid not in nodes:
            nodes[nid] = {"id": nid, "kinds": ["Authelia_Group"], "properties": {
                "name": "All users", "source": "authelia", "instance": inst,
                "collected_at": ts, "synthetic": True}}
            for u in data.users:
                if not u.disabled:
                    edge("Authelia_MemberOf",
                         node("Authelia_User", u.username, u.username), nid)
        return nid

    for u in data.users:
        node("Authelia_User", u.username, u.username, displayname=u.display_name,
             email=u.email, disabled=u.disabled)
        if u.disabled and u.groups:
            # First kind decides the icon, so this one goes first (red dot).
            nodes[_nid(inst, "user", u.username)]["kinds"] = [
                "Authelia_StaleUser", "Authelia_User"]
    for g in data.groups:
        node("Authelia_Group", g.name, g.name)
    for a in data.applications:
        node("Authelia_Application", a.domain, a.domain, is_wildcard=a.is_wildcard,
             **({"sensitivity": "high"} if a.domain in sensitive else {}))
    for b in data.auth_backends:
        node("Authelia_AuthBackend", b, b)

    for u in data.users:
        for g in u.groups:
            edge("Authelia_MemberOf", node("Authelia_User", u.username, u.username),
                 node("Authelia_Group", g, g))

    def requires_mfa(pid: str) -> None:
        for m in data.mfa_methods or ["any"]:
            edge("Authelia_RequiresMFA", pid, node("Authelia_MFAMethod", m, m))

    known = sorted({d for r in data.access_rules for d in r.domains})
    for r in data.access_rules:
        key = policy_key(r)
        while _nid(inst, "policy", key) in nodes:  # identical duplicate rule
            key += "-dup"
        pid = node("Authelia_Policy", key, f"rule_{r.index}", level=r.policy,
                   requires_mfa=r.policy in MFA_LEVELS, rule_index=r.index)
        if r.policy in MFA_LEVELS:
            requires_mfa(pid)
        for and_group in r.subjects:
            for subject in and_group:
                kind, _, val = subject.partition(":")
                if kind == "group":
                    edge("Authelia_AppliesTo", pid, node("Authelia_Group", val, val))
                elif kind == "user":
                    edge("Authelia_AppliesTo", pid, node("Authelia_User", val, val))
        conditions = [n for n in CONDITIONS if getattr(r, n)]
        matched: list[str] = []
        for pattern in r.domain_regex:
            hits = _regex_matches(pattern, known)
            if not hits:
                warnings.append(f"rule {r.index}: domain_regex {pattern!r} matched no known domain")
            matched += hits
        if any("(?P<" in pattern for pattern in r.domain_regex):
            conditions = conditions + ["domain_regex_group"]
        for d in dict.fromkeys([*r.domains, *matched]):
            aid = node("Authelia_Application", d, d, is_wildcard="*" in d,
                       **({"sensitivity": "high"} if d in sensitive else {}))
            edge("Authelia_AppliesTo", pid, aid)
            if _shadowed(data.access_rules, r, d):
                continue  # never takes effect for this domain
            edge("Authelia_ProtectedBy", pid, aid, rule_index=r.index)
            if r.policy == "deny":
                continue
            if not r.subjects:
                grant("all", "", d, r, conditions)
            for and_group in r.subjects:
                if len(and_group) != 1:
                    if not all(s.startswith(("user:", "group:")) for s in and_group):
                        warnings.append(f"rule {r.index}: AND-subject {and_group} skipped")
                        continue
                    for u in data.users:  # grant only users who satisfy every part
                        have = {f"user:{u.username}"} | {f"group:{g}" for g in u.groups}
                        if set(and_group) <= have:
                            grant("user", u.username, d, r, conditions)
                    continue
                kind, _, val = and_group[0].partition(":")
                if kind not in ("group", "user"):
                    warnings.append(f"rule {r.index}: unknown subject {and_group[0]!r}")
                    continue
                if kind == "group":
                    node("Authelia_Group", val, val)
                grant(kind, val, d, r, conditions)

    # Requests that no rule matches fall through to the default policy.
    if data.default_policy != "deny":
        last = 1 + max((r.index for r in data.access_rules), default=-1)
        domains = sorted({a.domain for a in data.applications}
                         | {d for r in data.access_rules for d in r.domains})
        for d in domains:
            rule = AccessRule(last, [d], data.default_policy, [])
            if _shadowed(data.access_rules, rule, d):
                continue
            pid = node("Authelia_Policy", "default", "default_policy",
                       level=data.default_policy,
                       requires_mfa=data.default_policy in MFA_LEVELS)
            if data.default_policy in MFA_LEVELS:
                requires_mfa(pid)
            aid = node("Authelia_Application", d, d, is_wildcard="*" in d)
            edge("Authelia_ProtectedBy", pid, aid)
            grant("all", "", d, rule, [])

    for c in data.oidc_clients:
        cid = node("Authelia_OIDCClient", c.client_id, c.client_id,
                   redirect_uris=c.redirect_uris, scopes=c.scopes,
                   authorization_policy=c.authorization_policy)
        if c.default_policy == "unknown":
            warnings.append(f"client {c.client_id}: unknown authorization_policy")
        elif not c.rules:
            if c.default_policy != "deny":
                edge("Authelia_CanAccess", all_users(), cid, policy=c.default_policy,
                     conditional=False)
        else:
            for u in data.users:
                if u.disabled:
                    continue
                decision, maybe = c.default_policy, ""
                for rule in c.rules:  # first match wins
                    if not _matches(SimpleNamespace(subjects=rule["subjects"]),
                                    u.username, u.groups):
                        continue
                    if rule["conditional"]:
                        maybe = maybe or (rule["policy"] if rule["policy"] != "deny" else "")
                        continue
                    decision = rule["policy"]
                    break
                policy = decision if decision != "deny" else maybe
                if policy:
                    edge("Authelia_CanAccess", node("Authelia_User", u.username, u.username),
                         cid, policy=policy, conditional=decision == "deny")
        for uri in c.redirect_uris:
            edge("Authelia_HasRedirectURI", cid, node("Authelia_RedirectURI", uri, uri))
        for scope in c.scopes:
            edge("Authelia_CanRequestScope", cid, node("Authelia_Scope", scope, scope))

    # Lets queries find broad groups without aggregation.
    counts = Counter(s for k, s, e in edges
                     if k == "Authelia_CanAccess" and e.startswith(f"authelia:{inst}:app:"))
    for nid, n in nodes.items():
        if n["kinds"][0] == "Authelia_Group":
            n["properties"]["app_count"] = counts[nid]

    payload = {"metadata": {"source_kind": "Authelia_Base"},
               "graph": {"nodes": list(nodes.values()), "edges": list(edges.values())}}
    return payload, warnings


def load_normalized(path: str | Path) -> AutheliaData:
    from app.models.canonical import (AccessRule, Application, CollectionMetadata,
                                      Group, OIDCClient, Policy, User)
    d = json.loads(Path(path).read_text())
    return AutheliaData(
        instance_id=d["instance_id"], default_policy=d["default_policy"],
        users=[User(**x) for x in d["users"]], groups=[Group(**x) for x in d["groups"]],
        applications=[Application(**x) for x in d["applications"]],
        access_rules=[AccessRule(**x) for x in d["access_rules"]],
        policies=[Policy(**x) for x in d["policies"]],
        oidc_clients=[OIDCClient(**x) for x in d["oidc_clients"]],
        auth_backends=d.get("auth_backends", []), mfa_methods=d.get("mfa_methods", []),
        schema_version=d["schema_version"], metadata=CollectionMetadata(**d["metadata"]))


if __name__ == "__main__":
    import sys
    from app.opengraph.validator import validate_opengraph
    src, out = sys.argv[1], sys.argv[2]
    payload, warns = map_to_opengraph(load_normalized(src))
    validate_opengraph(payload)
    Path(out).write_text(json.dumps(payload, indent=2))
    g = payload["graph"]
    print(f"nodes={len(g['nodes'])} edges={len(g['edges'])} warnings={len(warns)}")
    for w in warns:
        print("WARN", w)
