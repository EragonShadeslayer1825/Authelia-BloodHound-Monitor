import yaml
from sqlalchemy.orm import Session

from app.collectors.authelia_file_collector import collect_authelia_data
from app.findings.store import open_database, record_success
from app.notifications import slack
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph


def test_and_subjects_regex_oidc_and_split_config(tmp_path):
    main = {"access_control": {"default_policy": "deny", "rules": [
        {"domain": "and.x.com", "policy": "one_factor", "subject": [["group:a", "group:b"]]},
        {"domain": "re.x.com", "policy": "two_factor", "subject": "user:nobody"},
        {"domain_regex": "^re\\.x\\.com$", "policy": "one_factor", "subject": "group:a"}]}}
    oidc = {"identity_providers": {"oidc": {
        "authorization_policies": {"p": {"default_policy": "deny", "rules": [
            {"policy": "two_factor", "subject": "group:b"}]}},
        "clients": [{"client_id": "c", "authorization_policy": "p"}]}}}
    (tmp_path / "c.yml").write_text(yaml.safe_dump(main))
    (tmp_path / "o.yml").write_text(yaml.safe_dump(oidc))
    (tmp_path / "u.yml").write_text(
        "users:\n  both:\n    groups: [a, b]\n  only:\n    groups: [a]\n")
    payload, _ = map_to_opengraph(collect_authelia_data(
        [tmp_path / "c.yml", tmp_path / "o.yml"], tmp_path / "u.yml", "t", tmp_path))
    validate_opengraph(payload)
    got = {(e["start"]["value"].split(":", 2)[2], e["end"]["value"].split(":", 2)[2])
           for e in payload["graph"]["edges"] if e["kind"] == "Authelia_CanAccess"}
    assert got == {("user:both", "app:and.x.com"), ("group:a", "app:re.x.com"),
                   ("user:both", "oidc-client:c"), ("user:nobody", "app:re.x.com")}


def test_many_alerts_become_a_digest(monkeypatch):
    nodes = {str(i): {"label": f"u{i}", "objectId": f"u{i}"} for i in range(6)}
    sent = []
    monkeypatch.setenv("SLACK_MAX_ALERTS", "3")
    monkeypatch.setattr(slack, "post", lambda url, text, **kw: sent.append(text) or "")
    with Session(open_database("sqlite://")) as s:
        record_success(s, {"id": "q", "name": "Q", "severity": "high"},
                       {"nodes": nodes, "edges": []})
        assert slack.send_pending(s, "hook", "http://bh", sleep=lambda x: None) == 6
    assert len(sent) == 3 and "4 more" in sent[-1]
