# Phase 2 collector patch

## Apply
Copy the files in this patch into the repository, preserving their paths.
This patch adds `app/models/canonical.py`, expands the existing collector, and adds
a pipeline test. It keeps the existing `load_users()` and `load_access_rules()`
function names for compatibility with the current tests.

## Run
Install dependencies if needed:
`python -m pip install PyYAML pytest`

Run:
`python -m pytest -q`

The collector intentionally returns an empty OIDC client list when the supplied
configuration has no `identity_providers.oidc.clients` section. It does not infer
OIDC clients or retain secrets.

## Important
This is a Phase 2 starting patch, not yet a production-hardened collector.
The next pass should add an explicit allowed-base-directory path policy and
integration tests against the mounted lab config. Confirm the Authelia OIDC
configuration schema for the exact deployed version before relying on optional
OIDC fields.
