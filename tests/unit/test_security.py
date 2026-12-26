import pytest
from test_ui import setup  # noqa: F401

from app.bloodhound.client import check_transport


@pytest.mark.parametrize("url", ["https://bh.example.com", "http://localhost:8080",
                                 "http://host.docker.internal:8080"])
def test_allowed_urls(url):
    check_transport(url)


@pytest.mark.parametrize("url", ["http://bh.example.com", "http://localhost.evil.test", "bh:8080"])
def test_insecure_urls_rejected(url):
    with pytest.raises(RuntimeError):
        check_transport(url)


def test_requests_are_rate_limited(setup):
    client, _ = setup
    codes = [client.get("/login").status_code for _ in range(121)]
    assert codes[-1] == 429 and codes[0] == 200
    assert client.get("/healthz").status_code == 200
