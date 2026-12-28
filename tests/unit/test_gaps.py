from pathlib import Path

from app.models.canonical import AccessRule, Application, AutheliaData, OIDCClient
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph
from app.queries import clean


def test_new_relationships():
    data = AutheliaData(
        "t", "deny", applications=[Application("x.io")],
        access_rules=[AccessRule(0, ["x.io"], "two_factor", [["group:g"]])],
        oidc_clients=[OIDCClient("c", ["https://x.io/cb"], ["openid"])])
    payload = map_to_opengraph(data)[0]
    validate_opengraph(payload)
    kinds = {e["kind"] for e in payload["graph"]["edges"]}
    assert {"Authelia_RequiresMFA", "Authelia_AppliesTo",
            "Authelia_HasRedirectURI", "Authelia_CanRequestScope"} <= kinds


def test_default_queries_are_valid():
    import yaml
    for q in yaml.safe_load(Path("queries/default.yml").read_text())["queries"]:
        clean(q)
