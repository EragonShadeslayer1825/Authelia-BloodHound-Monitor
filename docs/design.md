# Phase 2 Design: Authelia Collector

## Objective
Collect Authelia configuration and convert it into a validated canonical
representation for subsequent BloodHound OpenGraph mapping.

## Architecture
Authelia YAML files
  -> Authelia File Collector
  -> Canonical Data Model
  -> Model Validation
  -> Normalized JSON Export

## File Collector
Location: app/collectors/authelia_file_collector.py

Responsibilities:
- Read Authelia YAML configuration and users database.
- Validate input structures and field types.
- Extract users and group memberships.
- Extract access-control rules.
- Extract OIDC client metadata.
- Exclude password hashes and client secrets.
- Construct the canonical data model.

## Canonical Model
Location: app/models/canonical.py

Responsibilities:
- Define normalized entities.
- Provide consistent data structures.
- Track schema version and collection metadata.
- Validate canonical data before export.

## JSON Exporter
Location: app/export_normalized.py

Responsibilities:
- Invoke the collector.
- Validate the canonical model.
- Serialize normalized JSON.
- Create output directories.
- Write output through a temporary file.

## Access-Control Representation
Rules retain their original order and configured attributes:
domains, domain_regex, policy, subjects, resources, networks,
methods and query conditions.

The collector does not evaluate the complete authorization decision.
Rule interpretation must follow Authelia's documented semantics.

## Error Handling
Invalid YAML, missing files, unexpected structures, invalid user records,
invalid policies, invalid OIDC structures, incorrect field types and
invalid query conditions should cause collection to fail.

## Security
- Password hashes are not exported.
- OIDC client secrets are not exported.
- Only explicitly supported fields are collected.
- Canonical data is validated before export.

## Testing
Unit tests cover:
- User and access-rule collection.
- Extended access-rule fields.
- Domain-regex rules.
- Invalid boolean values.
- Invalid query conditions.
- Canonical model validation.
- Duplicate entity detection.
- Malformed YAML.
- Invalid user and OIDC structures.
- Secret exclusion.
- Missing files.
- Nested output directory creation.

## Known Limitations
- Collection currently focuses on users, groups, access-control rules
  and OIDC client metadata.
- Not every Authelia configuration section is collected.
- Full authorization evaluation is not implemented.
- OpenGraph mapping and upload belong to subsequent phases.
- Additional Authelia versions require further fixtures and tests.

## Phase 2 Completion Criteria
- [ ] Collector reads Authelia YAML inputs.
- [ ] Canonical model is populated correctly.
- [ ] Access-control fields are preserved.
- [ ] Invalid input is rejected.
- [ ] Sensitive values are excluded.
- [ ] Canonical validation passes.
- [ ] Normalized JSON export succeeds.
- [ ] Unit tests pass.

Output: validated normalized JSON ready for Phase 3 mapping.
