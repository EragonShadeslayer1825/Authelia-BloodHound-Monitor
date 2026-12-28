# Implementation plan
Written after the build, to record the phases in the specification and their status.

| Phase | Output in this repository | Open items |
|---|---|---|
| 1 Research and design | design.md, data-model.md, sample-opengraph.json | |
| 2 Collector | app/collectors/, phase2-collector.md | single configuration file only |
| 3 Mapper | app/opengraph/, phase3-mapper.md | AND subjects and domain_regex not mapped |
| 4 BloodHound | app/bloodhound/client.py, live test | attach live evidence |
| 5 Queries and findings | app/queries.py, app/findings/ | |
| 6 Slack | app/notifications/slack.py | no digest for large first runs |
| 7 Web UI | app/ui/ | one password, no roles |
| 8 Hardening | hardening-checklist.md, deployment.md, tests | |
