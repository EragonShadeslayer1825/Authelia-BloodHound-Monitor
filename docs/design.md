# Design

## Goal
Show who can reach which Authelia-protected application as a BloodHound graph,
and alert on risky results.

## Architecture
```mermaid
flowchart LR
  F[Authelia YAML, read only] --> C[File collector]
  API[Authelia health + OIDC metadata, optional] --> W
  W[Worker] --> C --> N[Canonical model] --> M[Mapper] --> V[Validator]
  V --> BC[BloodHound client] --> BH[(BloodHound CE)]
  W --> Q[Query runner] --> BH
  Q --> DB[(PostgreSQL)]
  DB --> S[Slack notifier]
  U[Web UI, FastAPI + Jinja] --> DB
  U --> BH
```

## Components
| Component | Code | Responsibility |
|---|---|---|
| Collector | `app/collectors/` | Parse and check YAML; optional API check |
| Canonical model | `app/models/canonical.py` | Source-independent entities |
| Mapper, validator | `app/opengraph/` | Build and check the graph |
| BloodHound client | `app/bloodhound/client.py` | HMAC auth, upload, Cypher |
| Query and findings | `app/queries.py`, `app/run_queries.py`, `app/findings/` | Run, deduplicate, lifecycle |
| Slack | `app/notifications/slack.py` | Alerts with retry |
| Worker | `app/worker.py` | Sync and query timers |
| UI | `app/ui/` | Dashboard, queries, findings, settings |

## Data flow
1. Collect users, groups, rules, OIDC clients, backend types and enabled second factors.
2. Map to OpenGraph and validate. An invalid graph is not uploaded.
3. Remove old Authelia data (`BLOODHOUND_REPLACE`), upload, wait for ingestion.
4. Run enabled queries, update findings, queue and send alerts.

## Error handling
- Jobs are retried after 30 s and 120 s.
- If sync fails, queries are skipped in that cycle.
- A failed or truncated query, or a graph with no users, resolves no findings.
- Slack failures are stored and retried; they do not stop detection.
- If removing old data fails, a warning is logged and upload continues.

## Finding lifecycle
New result: `open`. Missing from a complete run: `resolved`. Returns again:
`open`, with a new alert. `acknowledged` stays while present.
With `dedup: source`, a new target on an existing finding reopens it and alerts again.
`false_positive` never changes. A finding marked resolved by hand reopens if the
result is still there. Deduplication is by result row, or by starting node
(`dedup: source`).

## Database
Findings, alerts, queries, query runs, job runs, settings, metrics and the audit log.
Alembic migrations run on start.

## Security boundaries
- Authelia files: read only, restricted to one folder; no hashes or client secrets kept.
- Secrets: environment or `.env` only.
- UI: password, CSRF tokens, rate limits, bound to localhost.
- Cypher: keyword-based read-only check; a separate query token is supported.
- BloodHound: HTTPS required unless on the same host.

## Deployment
Docker Compose: `db`, `app` (worker), `ui`. BloodHound and Authelia run separately.

## Decisions and tradeoffs
| Decision | Reason | Cost |
|---|---|---|
| File collection first | Required MVP; APIs do not expose the user database | API mode is only a health/metadata check |
| Policy as a node | Keeps rule provenance | More nodes |
| Policy ID hashes what a rule matches | Reordering keeps the ID | Editing a rule creates a new ID |
| Plain worker loop | Simple, no overlapping runs | No cron-style schedules |
| Server-rendered UI | Small, no frontend build | Basic interface |
| One UI password | Simple for MVP | No roles or per-user audit |
