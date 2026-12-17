# OpenGraph notes (BloodHound CE v9.11.0)

1. Colons in node IDs accepted? YES (tested with authelia:lab:user:alice)
2. Nodes need objectid? NO, "id" field is enough
3. Custom edges show up in BloodHound? YES, drawn as dashed lines
   (probably "non-traversable" for pathfinding, TO VERIFY in docs)

Also confirmed:
- API auth works with HMAC-signed requests (token ID + key), lab/bh_test.py
- Cypher via POST /api/v2/graphs/cypher works
- Custom nodes show a "?" icon until icons are configured (cosmetic)