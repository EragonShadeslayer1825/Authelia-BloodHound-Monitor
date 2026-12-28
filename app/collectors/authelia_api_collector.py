"""Mode B: documented, read-only Authelia endpoints.

Authelia has no API that lists users, groups or access rules, so this only
checks health and reads OIDC metadata. File collection stays the data source.
"""
import requests

from app.bloodhound.client import check_transport
from app.log import event


def collect_api(base_url: str, timeout: int = 10, get=requests.get) -> dict:
    """Return {"healthy": bool, "oidc_scopes": [...]}; never raises."""
    base = base_url.rstrip("/")
    result = {"healthy": False, "oidc_scopes": []}
    try:
        check_transport(base)
        r = get(f"{base}/api/health", timeout=timeout, allow_redirects=False)
        result["healthy"] = r.status_code == 200
        r = get(f"{base}/.well-known/openid-configuration", timeout=timeout,
                allow_redirects=False)
        if r.status_code == 200:
            result["oidc_scopes"] = list(r.json().get("scopes_supported") or [])
    except (RuntimeError, ValueError, AttributeError, requests.RequestException) as exc:
        event("authelia_api_error", 30, error=type(exc).__name__)
    return result
