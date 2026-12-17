"""Validate OpenGraph payload before upload."""


def validate_opengraph(payload: dict) -> None:
    g = payload.get("graph")
    if not isinstance(g, dict):
        raise ValueError("missing 'graph'")
    ids: set[str] = set()
    for n in g.get("nodes", []):
        nid = n.get("id")
        if not nid or not nid.startswith("authelia:"):
            raise ValueError(f"bad node id: {nid!r}")
        if nid in ids:
            raise ValueError(f"duplicate node id: {nid}")
        ids.add(nid)
        if not n.get("kinds") or not all(k.startswith("Authelia_") for k in n["kinds"]):
            raise ValueError(f"bad kinds on {nid}")
        p = n.get("properties", {})
        for f in ("name", "source", "instance"):
            if not p.get(f):
                raise ValueError(f"node {nid} missing property {f}")
    for e in g.get("edges", []):
        if not str(e.get("kind", "")).startswith("Authelia_"):
            raise ValueError(f"bad edge kind: {e.get('kind')!r}")
        for side in ("start", "end"):
            v = e.get(side, {}).get("value")
            if v not in ids:
                raise ValueError(f"edge {e['kind']} {side} references unknown node {v!r}")
