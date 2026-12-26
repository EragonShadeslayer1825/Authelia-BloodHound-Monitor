"""Map canonical AutheliaData -> BloodHound OpenGraph JSON (deterministic IDs)."""
import json
import re
from pathlib import Path
from typing import Any

from app.models.canonical import AutheliaData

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


def _matches(rule, name: str, groups: list[str]) -> bool:
    """Does the rule's subject list (outer OR, inner AND) match this user?"""
    have = {f"user:{name}"} | {f"group:{g}" for g in groups}
    return not rule.subjects or any(set(a) <= have for a in rule.subjects)


def map_to_opengraph(data: AutheliaData) -> tuple[dict[str, Any], list[str]]:
    """Return (opengraph_payload, warnings)."""
    data.validate()
    inst, ts = data.instance_id, data.metadata.collected_at
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    warnings: list[str] = []

    def node(kind: str, key: str, label: str, **props) -> str:
        nid = _nid(inst, {"Authelia_User": "user", "Authelia_Group": "group",
                          "Authelia_Application": "app", "Authelia_Policy": "policy",
                          "Authelia_OIDCClient": "oidc-client"}[kind], key)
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
                and not r.domain_regex]
        if len(hard) < len(denies):
            conditions = conditions + ["earlier_deny"]
        aid = _nid(inst, "app", domain)

        if kind == "user":
            groups = next((u.groups for u in data.users if u.username == name), [])
            if not any(_matches(r, name, groups) for r in hard):
                access(node("Authelia_User", name, name), aid, rule, conditions)
            return

        # Does a deny cover the whole group (or everybody)?
        if any(not r.subjects or (kind == "group" and [f"group:{name}"] in r.subjects)
               for r in hard):
            return
        members = [u for u in data.users
                   if (not u.disabled if kind == "all" else name in u.groups)]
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

    if data.default_policy != "deny":
        warnings.append(f"default_policy {data.default_policy!r} not mapped")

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
        node("Authelia_Application", a.domain, a.domain, is_wildcard=a.is_wildcard)

    for u in data.users:
        for g in u.groups:
            edge("Authelia_MemberOf", node("Authelia_User", u.username, u.username),
                 node("Authelia_Group", g, g))

    for r in data.access_rules:
        pname = f"rule_{r.index}"
        pid = node("Authelia_Policy", pname, pname, level=r.policy,
                   requires_mfa=r.policy in MFA_LEVELS, rule_index=r.index)
        conditions = [n for n in CONDITIONS if getattr(r, n)]
        for d in r.domains:
            aid = node("Authelia_Application", d, d, is_wildcard="*" in d)
            edge("Authelia_ProtectedBy", pid, aid, rule_index=r.index)
            if r.policy == "deny":
                continue
            if not r.subjects:
                grant("all", "", d, r, conditions)
            for and_group in r.subjects:
                if len(and_group) != 1:
                    warnings.append(f"rule {r.index}: AND-subject {and_group} skipped")
                    continue
                kind, _, val = and_group[0].partition(":")
                if kind not in ("group", "user"):
                    warnings.append(f"rule {r.index}: unknown subject {and_group[0]!r}")
                    continue
                if kind == "group":
                    node("Authelia_Group", val, val)
                grant(kind, val, d, r, conditions)
        if r.domain_regex:
            warnings.append(f"rule {r.index}: domain_regex not mapped")

    for c in data.oidc_clients:
        node("Authelia_OIDCClient", c.client_id, c.client_id,
             redirect_uris=c.redirect_uris, scopes=c.scopes)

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
