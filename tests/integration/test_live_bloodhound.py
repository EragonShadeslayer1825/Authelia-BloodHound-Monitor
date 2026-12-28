"""Real BloodHound CE. Set RUN_LIVE=1 and the token in .env. Use a lab instance:
it uploads test nodes with instance ID "live-test" and does not delete them."""
import os
from pathlib import Path

import pytest
import yaml

from app.bloodhound.client import BloodHoundClient, load_env
from app.collectors.authelia_file_collector import collect_authelia_data
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "tests" / "fixtures"
pytestmark = pytest.mark.skipif(os.environ.get("RUN_LIVE") != "1", reason="RUN_LIVE is not 1")


@pytest.fixture(scope="module")
def client():
    load_env(ROOT / ".env")
    return BloodHoundClient.from_env(os.environ.get("BLOODHOUND_URL", "http://localhost:8080"))


def test_upload_and_read_back(client):
    payload, _ = map_to_opengraph(collect_authelia_data(
        FIX / "configuration.yml", FIX / "users_database.yml", "live-test", FIX))
    validate_opengraph(payload)
    assert client.wait_for_ingest(client.upload(payload))
    assert client.cypher("MATCH (n:Authelia_User) WHERE n.instance = 'live-test' "
                         "RETURN n")["nodes"]


@pytest.mark.parametrize("query", yaml.safe_load(
    (ROOT / "queries" / "default.yml").read_text(encoding="utf-8"))["queries"],
    ids=lambda q: q["id"])
def test_default_query_runs(client, query):
    client.cypher(query["cypher"])  # raises if BloodHound rejects it
