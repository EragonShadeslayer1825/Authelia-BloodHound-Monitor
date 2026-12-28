# Authelia → BloodHound Attack Path Monitor

## Overview
Reads Authelia configuration files, turns users, groups and access rules into a
BloodHound OpenGraph, uploads it to BloodHound CE, runs Cypher queries on a
timer, stores findings and sends Slack alerts.

## Architecture
```mermaid
flowchart LR
  A[Authelia YAML, read only] --> C[Collector] --> N[Canonical model] --> M[OpenGraph mapper + validator]
  M --> B[(BloodHound CE)]
  W[Worker timer] --> C
  W --> Q[Query runner] --> B
  Q --> D[(PostgreSQL)] --> S[Slack]
  U[Web UI] --> D
```
Compose services: `db` (PostgreSQL), `app` (worker), `ui` (port 8000, localhost only).

## Prerequisites
- Docker with Compose v2 (Docker Desktop on Windows/macOS)
- A running BloodHound CE (tested: 9.11.0; lab file in `lab/bloodhound/`)
- Authelia files (tested: 4.39.28). A synthetic sample is in `examples/authelia/`
- Optional: a Slack Incoming Webhook

## Docker deployment
```bash
cp .env.example .env            # PowerShell: Copy-Item .env.example .env
# fill in DB_PASSWORD, UI_PASSWORD (12+ characters) and the BloodHound token
docker compose up -d --build
docker compose exec app app migrate
docker compose exec app app import-queries queries/default.yml
```
Open http://localhost:8000. More in [docs/deployment.md](docs/deployment.md).

## Configuration
Environment variables and `.env` override the YAML file. Secrets go only in
`.env`; all variables are listed in `.env.example`.

For YAML settings, copy `config.example.yml` to `config/config.yml`, edit it
(replace the example URLs and instance ID) and add
`CONFIG_FILE=/app/config/config.yml` to `.env`. Docker Compose already sets the
BloodHound URLs and Authelia folder, so those keys apply only without Docker.

| Setting | Meaning |
|---|---|
| `SYNC_INTERVAL_MINUTES`, `QUERY_INTERVAL_MINUTES` | Timers (also in Settings) |
| `BLOODHOUND_REPLACE` | Delete old Authelia data before upload (default true) |
| `BLOODHOUND_QUERY_TOKEN_ID` / `_KEY` | Optional separate token for queries |
| `SENSITIVE_APPS` | Comma-separated domains marked high sensitivity |
| `METRICS_TOKEN` | Enables `/metrics` (`Authorization: Bearer <token>`) |
| `AUTHELIA_MODE=api`, `AUTHELIA_BASE_URL` | Also check Authelia health and OIDC metadata |

## Authelia setup
Set `AUTHELIA_CONFIG_PATH` in `.env` to the folder holding `configuration.yml`
and `users_database.yml`. It is mounted read only. Without it the sample is used.
Password hashes and client secrets are not collected. On Linux the files must be
readable by user ID 10001.

Split configuration: list extra files in `AUTHELIA_EXTRA_CONFIGS`. On Linux,
run `sudo chgrp 10001 .env && chmod 640 .env`. The lab Authelia compose file
needs your own `lab/authelia/config/` (not committed, it holds secrets).

## BloodHound setup
On native Linux the lab BloodHound listens on `127.0.0.1`, which containers
cannot reach. Set `BLOODHOUND_HOST=172.17.0.1` for the lab and point
`BLOODHOUND_DOCKER_URL` at your host.
1. Start BloodHound CE and sign in.
2. Create an API token for a dedicated user (profile → API key management).
3. Put the ID and key in `BLOODHOUND_TOKEN_ID` and `BLOODHOUND_TOKEN_KEY`.

The upload token needs a role that can upload and, for `BLOODHOUND_REPLACE`,
delete graph data. Queries can use a separate, lower-privilege token.
A remote BloodHound must use HTTPS (`BLOODHOUND_DOCKER_URL`, and set `BLOODHOUND_PUBLIC_URL` for links).

## Slack setup
Create an Incoming Webhook at https://api.slack.com/apps, set
`SLACK_WEBHOOK_URL`, then use **Settings → Test Slack**.

## Query authoring
`id` is optional (made from the name). Settings saved in the UI override `.env`
until cleared. The Authelia folder must stay inside the mounted folder.
Add queries in the UI or import YAML:
```yaml
queries:
  - id: my-query            # lowercase letters, digits, hyphens
    name: My query
    description: Why it matters
    severity: high          # critical, high, medium, low
    remediation: What to do
    tags: [access]
    result_limit: 500
    interval_minutes: 0     # 0 = every cycle
    dedup: row              # row, or source (starting node)
    enabled: true
    alerting: true
    cypher: |
      MATCH p=(:Authelia_User)-[:Authelia_MemberOf]->(:Authelia_Group)
      RETURN p
```
Queries must be read only and must return paths or nodes, not scalar columns.
Node kinds: `Authelia_User`, `Authelia_Group`, `Authelia_Application`,
`Authelia_Policy`, `Authelia_OIDCClient`. Edges: `Authelia_MemberOf`,
`Authelia_CanAccess`, `Authelia_ProtectedBy` (policy → application).
Examples are in `queries/default.yml`. Authelia has no application
sensitivity, so set it with `SENSITIVE_APPS`.

## Troubleshooting
| Symptom | Check |
|---|---|
| `add DB_PASSWORD to .env` | Fill in `.env` |
| `ui` keeps restarting | `UI_PASSWORD` needs 12+ characters |
| `missing 'BLOODHOUND_TOKEN_ID' in .env` | Set both token values |
| Connection refused to BloodHound | It must be reachable from the container |
| 401 from BloodHound | Wrong token, or host clock is off |
| New example queries not shown | Run `app import-queries` (only an empty table is seeded) |
| Database password rejected after a change | The volume keeps the first password |

Logs: `docker compose logs app ui`. Health: `/healthz`, `/readyz`.

## Testing
```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
Or run them in Docker against a throwaway PostgreSQL:
```bash
docker compose -f docker-compose.test.yml run --rm test
docker compose -f docker-compose.test.yml down
```
Alerts above `SLACK_MAX_ALERTS` (default 1000) in one run are sent as a short digest.

`RUN_LIVE=1` also uploads test data to your BloodHound (use a lab instance) and
runs the default queries. `scripts/collect-evidence.ps1` saves the output.

## Production checklist
See [docs/hardening-checklist.md](docs/hardening-checklist.md).

## Upgrade notes
Back up the database, get the new code, then `docker compose up -d --build`.
Migrations run on start.

## Security considerations
- Single UI password; CSRF protection; login and request rate limits.
- UI is published on localhost only. Put an HTTPS reverse proxy in front for remote use.
- Cypher is checked for write operations. This is a keyword check, not a parser.
- `.env` holds plain-text secrets; restrict its file permissions.

## Known limitations
- Users and groups come from files; API mode only adds health and OIDC metadata.
- Networks, methods, resources and query conditions are marked, not evaluated.
  `domain_regex` is matched only against domains named elsewhere in the rules.
- One UI password; no roles.
- A plain worker loop is used instead of APScheduler.
- MFA methods are those enabled in configuration, not what each user enrolled.
