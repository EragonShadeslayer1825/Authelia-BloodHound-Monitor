import json
from pathlib import Path

import pytest

from app.collectors.authelia_file_collector import (
    collect_authelia_data, load_oidc_clients)

FIX = Path(__file__).resolve().parent.parent / "fixtures"
CFG = FIX / "configuration_oidc.yml"
USERS = FIX / "users_database.yml"


def test_clients_parsed():
    clients = load_oidc_clients(CFG, FIX)
    assert [c.client_id for c in clients] == ["grafana", "wiki"]
    assert clients[0].redirect_uris == ["https://grafana.lab.local/login/generic_oauth"]
    assert clients[0].scopes == ["openid", "profile", "groups"]
    assert len(clients[1].redirect_uris) == 2


def test_client_secret_never_stored():
    data = collect_authelia_data(CFG, USERS, "t", FIX)
    blob = json.dumps(data.to_dict())
    assert "FAKE_SECRET" not in blob
    assert "client_secret" not in blob


def test_missing_client_id_rejected(tmp_path):
    p = tmp_path / "c.yml"
    p.write_text("identity_providers:\n  oidc:\n    clients:\n      - redirect_uris: []\n")
    with pytest.raises(ValueError):
        load_oidc_clients(p, tmp_path)


def test_clients_must_be_list(tmp_path):
    p = tmp_path / "c.yml"
    p.write_text("identity_providers:\n  oidc:\n    clients: nope\n")
    with pytest.raises(ValueError):
        load_oidc_clients(p, tmp_path)
