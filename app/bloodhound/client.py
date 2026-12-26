"""Small BloodHound CE client: signed requests, upload, read-only Cypher."""
import base64
import hashlib
import hmac
import json
import os
import time
from datetime import datetime
from pathlib import Path

import requests

from app.log import event


def load_env(path: Path = Path(".env")) -> None:
    """Read KEY=value lines, tolerating spaces around '='."""
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            key, sep, value = line.partition("=")
            if sep and not key.strip().startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


class BloodHoundClient:
    def __init__(self, base_url: str, token_id: str, token_key: str,
                 timeout: int | None = None):
        timeout = timeout or int(os.environ.get("BLOODHOUND_TIMEOUT") or 60)
        self.base = base_url.rstrip("/")
        self.token_id, self._key, self.timeout = token_id, token_key, timeout

    @classmethod
    def from_env(cls, base_url: str) -> "BloodHoundClient":
        load_env()
        try:
            return cls(base_url, os.environ["BLOODHOUND_TOKEN_ID"],
                       os.environ["BLOODHOUND_TOKEN_KEY"])
        except KeyError as exc:
            raise RuntimeError(f"missing {exc} in .env") from None

    def request(self, method: str, uri: str, body: bytes = b"") -> requests.Response:
        """HMAC signing: method+URI, then date to the hour, then body."""
        now = datetime.now().astimezone().isoformat()
        key = self._key.encode()
        for part in (f"{method}{uri}".encode(), now[:13].encode(), body):
            key = hmac.new(key, part, hashlib.sha256).digest()
        headers = {"Authorization": f"bhesignature {self.token_id}",
                   "RequestDate": now,
                   "Signature": base64.b64encode(key).decode(),
                   "Content-Type": "application/json"}
        return requests.request(method, self.base + uri, headers=headers,
                                data=body, timeout=self.timeout)

    def _post(self, uri: str, body: bytes = b"") -> requests.Response:
        r = self.request("POST", uri, body)
        if not r.ok:
            raise RuntimeError(f"POST {uri} failed: {r.status_code} {r.text[:300]}")
        return r

    def _read(self, uri: str, body: bytes, sleep=time.sleep) -> requests.Response:
        """Retry read-only requests on temporary failures. Never used for uploads."""
        for attempt in (1, 2, 3):
            try:
                r = self.request("POST", uri, body)
                if r.status_code not in (429, 502, 503, 504) or attempt == 3:
                    return r
                reason = f"HTTP {r.status_code}"
            except requests.ConnectionError as exc:  # timeouts of slow queries are not retried
                if attempt == 3:
                    raise
                reason = type(exc).__name__
            event("bloodhound_retry", 30, attempt=attempt, reason=reason)
            sleep(2 ** attempt)

    def upload(self, payload: dict) -> int:
        job = self._post("/api/v2/file-upload/start").json()["data"]["id"]
        self._post(f"/api/v2/file-upload/{job}", json.dumps(payload).encode())
        self._post(f"/api/v2/file-upload/{job}/end")
        return job

    def cypher(self, query: str) -> dict:
        """Return {"nodes": {...}, "edges": [...]}; empty when nothing matches."""
        uri = "/api/v2/graphs/cypher"
        body = json.dumps({"query": query, "include_properties": True}).encode()
        r = self._read(uri, body)
        if r.status_code == 404:  # BloodHound's answer for "no results"
            return {"nodes": {}, "edges": []}
        if not r.ok:
            raise RuntimeError(f"query failed: {r.status_code} {r.text[:300]}")
        data = r.json().get("data") or {}
        return {"nodes": data.get("nodes") or {}, "edges": data.get("edges") or []}

    def set_icon(self, kind: str, name: str, color: str) -> None:
        uri = "/api/v2/custom-nodes"
        icon = {"type": "font-awesome", "name": name, "color": color}
        r = self.request("POST", uri, json.dumps(
            {"custom_types": {kind: {"icon": icon}}}).encode())
        if r.status_code == 409:  # already registered: update it
            r = self.request("PUT", f"{uri}/{kind}",
                             json.dumps({"config": {"icon": icon}}).encode())
        if not r.ok:
            print(f"WARNING: could not set icon: {r.status_code} {r.text[:200]}")
