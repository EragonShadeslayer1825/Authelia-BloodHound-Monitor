# Level 1 changes
1. Docker: remote BloodHound via BLOODHOUND_DOCKER_URL and BLOODHOUND_PUBLIC_URL.
2. Query `id` is optional (made from the name).
3. Table/column queries are rejected and never resolve findings. The specification's
   column-returning examples must be written as paths (see queries/default.yml).
4. `dedup: source`: a new target alerts again. Older findings start tracking on their first run.
5. UI test and health check use the query token.
6. config/queries.yml added for the specification's import command.
7. Authelia folder, BloodHound URLs and log level can be changed in Settings.
8. Audit log table (migration 0003), JSON log lines, shown in Settings.
9. Live BloodHound test and scripts/collect-evidence.ps1.
10. docs/implementation-plan.md and docs/research-notes.md.
