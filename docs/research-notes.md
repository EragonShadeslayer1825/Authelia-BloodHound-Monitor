# Research notes
- BloodHound CE 9.11.0: requests are HMAC signed with a token ID and key. See opengraph-notes.md.
- A Cypher search with no results answers 404.
- Only nodes and edges become findings, so queries must return paths or nodes.
- Authelia has no API that lists users, groups or access rules, so files are the data source.
- Authelia applies the first matching access rule.
