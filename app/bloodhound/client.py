"""Small BloodHound CE client: signed requests, upload, read-only Cypher."""
import base64
import hashlib
import hmac
import json
import os
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import requests

from app.log import event


def load_env(path: Path = Path(".env")) -> None:
    """Read KEY=value lines, tolerating spaces around '='."""
    if path.is_file():
        try:
            content = path.read_text(encoding="utf-8-sig")
        except PermissionError:
            raise SystemExit("Cannot read .env. On Linux run: "
                             "sudo chgrp 10001 .env && chmod 640 .env") from None
        for line in content.splitlines():
            key, sep, value = line.partition("=")
            if sep and value.strip() and not key.strip().startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
    from app.config import load_config
    load_config()


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}


def check_transport(url: str) -> None:
    """HTTPS is required, except for a BloodHound on this machine (the lab)."""
    parts = urlsplit(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
        return
    raise RuntimeError("BLOODHOUND_URL must use https:// for a remote server")


# BloodHound job statuses that will not change any more (2 is "complete")
BAD_END = {-1: "invalid", 3: "canceled", 4: "timed out", 5: "failed",
           8: "partially complete"}


class BloodHoundClient:
    def __init__(self, base_url: str, token_id: str, token_key: str,
                 timeout: int | None = None):
        timeout = timeout or int(os.environ.get("BLOODHOUND_TIMEOUT") or 60)
        self.base = base_url.rstrip("/")
        self.token_id, self._key, self.timeout = token_id, token_key, timeout

    @classmethod
    def from_env(cls, base_url: str, role: str = "") -> "BloodHoundClient":
        """role="QUERY" prefers a separate read-only token if one is set."""
        load_env()
        prefix = "BLOODHOUND_"
        if role and os.environ.get(f"{prefix}{role}_TOKEN_ID"):
            prefix += f"{role}_"
        try:
            return cls(base_url, os.environ[f"{prefix}TOKEN_ID"],
                       os.environ[f"{prefix}TOKEN_KEY"])
        except KeyError as exc:
            raise RuntimeError(f"missing {exc} in .env") from None

    def request(self, method: str, uri: str, body: bytes = b"") -> requests.Response:
        """HMAC signing: method+URI, then date to the hour, then body."""
        check_transport(self.base)
        now = datetime.now().astimezone().isoformat()
        key = self._key.encode()
        for part in (f"{method}{uri}".encode(), now[:13].encode(), body):
            key = hmac.new(key, part, hashlib.sha256).digest()
        headers = {"Authorization": f"bhesignature {self.token_id}",
                   "RequestDate": now,
                   "Signature": base64.b64encode(key).decode(),
                   "Content-Type": "application/json"}
        return requests.request(method, self.base + uri, headers=headers,
                                data=body, timeout=self.timeout,
                                allow_redirects=False)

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

    def clear_source(self, kind: str, sleep=time.sleep) -> bool:
        """Delete everything ingested under source kind, so removed data goes.

        Needs a token allowed to delete data. False if the kind is not there yet.
        """
        r = self.request("GET", "/api/v2/graphs/source-kinds")
        if r.status_code == 404:
            r = self.request("GET", "/api/v2/graphs/source_kinds")
        if not r.ok:
            raise RuntimeError(f"cannot list source kinds: {r.status_code}")
        data = r.json().get("data") or {}
        kinds = data.get("kinds", []) if isinstance(data, dict) else data
        ids = [k["id"] for k in kinds if k.get("name") == kind]
        if not ids:
            return False
        self._post("/api/v2/clear-database",
                   json.dumps({"deleteSourceKinds": ids}).encode())
        probe = f"MATCH (n:{kind}) RETURN n LIMIT 1"
        for _ in range(60):  # deletion runs in the background
            if not self.cypher(probe)["nodes"]:
                return True
            sleep(5)
        raise RuntimeError("old data not deleted after 5 minutes")

    def job_status(self, job: int) -> int | None:
        """Status of one upload job, or None if it cannot be read."""
        try:
            r = self.request("GET", f"/api/v2/file-upload?id=eq:{int(job)}")
            rows = r.json().get("data") if r.ok else None
            return next((x["status"] for x in rows or [] if x.get("id") == job), None)
        except (requests.RequestException, ValueError, KeyError, AttributeError):
            return None

    def wait_for_ingest(self, job: int, limit: int = 600, sleep=time.sleep) -> bool:
        """True when complete, False if the status is unreadable.

        Raises RuntimeError if the job ends badly or takes longer than limit seconds.
        """
        unread = 0
        for waited in range(0, limit + 1, 5):
            status = self.job_status(job)
            if status == 2:
                return True
            if status in BAD_END:
                raise RuntimeError(f"upload job {job} {BAD_END[status]}")
            unread = unread + 1 if status is None else 0
            if unread == 3:
                return False
            if waited < limit:
                sleep(5)
        raise RuntimeError(f"upload job {job} not finished after {limit} seconds")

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
        if data.get("literals"):  # never treat a table result as "nothing found"
            raise RuntimeError("query returned table values; return paths or nodes only")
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
