import base64
import hashlib
import hmac
import json
import os
from datetime import datetime

import requests
from dotenv import load_dotenv

load_dotenv()  # reads BLOODHOUND_TOKEN_ID / BLOODHOUND_TOKEN_KEY from .env

BASE = "http://localhost:8080"
TOKEN_ID = os.environ["BLOODHOUND_TOKEN_ID"]
TOKEN_KEY = os.environ["BLOODHOUND_TOKEN_KEY"]


def signed_request(method: str, uri: str, body: bytes = b""):
    """Send a request signed the way BloodHound CE expects."""
    now = datetime.now().astimezone().isoformat()  # RFC3339 timestamp

    # Step 1: sign "METHOD + URI" with the token key
    digest = hmac.new(TOKEN_KEY.encode(), None, hashlib.sha256)
    digest.update(f"{method}{uri}".encode())
    # Step 2: sign the date (first 13 chars = up to the hour)
    digest = hmac.new(digest.digest(), None, hashlib.sha256)
    digest.update(now[:13].encode())
    # Step 3: sign the request body
    digest = hmac.new(digest.digest(), None, hashlib.sha256)
    digest.update(body)

    headers = {
        "Authorization": f"bhesignature {TOKEN_ID}",
        "RequestDate": now,
        "Signature": base64.b64encode(digest.digest()).decode(),
        "Content-Type": "application/json",
    }
    return requests.request(method, BASE + uri, headers=headers, data=body, timeout=30)


# Test 1: does authentication work?
r = signed_request("GET", "/api/v2/self")
print("auth test  :", r.status_code)

# Test 2: run a real Cypher query on the Authelia graph
query = {"query": "MATCH (u:Authelia_User) RETURN u", "include_properties": True}
r = signed_request("POST", "/api/v2/graphs/cypher", json.dumps(query).encode())
print("cypher test:", r.status_code)
if r.ok:
    nodes = r.json().get("data", {}).get("nodes", {})
    print("users found:", len(nodes))
else:
    print("error body :", r.text[:300])