# VulnDesk — M3 PostgreSQL schema implementation and verification

## Status and scope

M2 design was merged in PR #4 and independently validated on Windows. M3 implements its target in executable PostgreSQL 16 SQL. The source checkers and Python compilation passed in the authoring workspace. The user then ran the isolated Docker test suite and development migrations on Windows on 2026-12-27: **57 tests passed in 0.78s**, and all six migrations applied with a successful repeat/checksum check. This is actual PostgreSQL runtime evidence; the original source checks alone did not establish runtime correctness.

### Implementation

| Ordered migration | Responsibility |
| --- | --- |
| 001_initial_schema.sql | Immutable parser/canonical array validator/range matcher, vendor and product |
| 002_users_and_roles.sql | team and app_user; membership and username/email rules |
| 003_vulnerability_data.sql | vulnerability, cwe, kev_entry, vulnerability_cwe, vuln_affected_product, epss_score |
| 004_findings_and_assets.sql | asset, asset_software, finding, ticket, ticket_event |
| 005_indexes_and_constraints.sql | Nine additional integrity uniqueness rules |
| 007_read_views.sql | CVSS severity and most recent imported EPSS views |

The 15 application base tables remain in public; the one technical migration ledger is under vulndesk_meta, outside the conceptual model. The original 006_seed_support.sql is reserved for M4 and intentionally excluded. All 20 FKs map to explicit PKs and retention actions. Required fields are NOT NULL. Row checks include positive generated identifiers, nonblank fields, version vector shape/presence/order, user membership, ticket state and event payload shape. Version text remains original; supported numeric strings produce a stored generated array, unsupported strings produce NULL. The matcher accepts only supported canonical versions and already-approved range criteria.

Two initial security-invoker views provide vulnerability_severity and latest_epss. Severity thresholds implement FIRST CVSS v3.1's qualitative scale and a project-specific unknown label. The database only accepts ordered, canonical **base-only** CVSS v3.1 vector text when a score exists. The M4 importer must parse valid source metrics regardless of ordering, validate score consistency, extract/canonicalize base metrics, and document skipped/unknown cases. SQL checks do not calculate the actual CVSS score. The Argon2id check is a format guard, not password verification; M5 implements real hashing/verification with validated parameters.

### Explicit migration safety

- Run `python -m scripts.migrate` inside the app container. The runner refuses databases other than vulndesk_dev or vulndesk_test, and requires major version 16.
- Ordered SQL files are applied under a project advisory transaction lock in one transaction. The metadata ledger records filename, SHA-256 (normalized line endings), and application timestamp.
- Repeated run with matching history is a no-op. Changed/unknown history is rejected. An untracked preexisting application table causes CREATE TABLE to fail and the pending transaction to roll back; the runner does not silently adopt it.
- Do not change an applied SQL file; add a new, explicitly ordered migration.
- No migrations on web startup, no automatic seed, no DROP/TRUNCATE or destructive reset.
- `--check` is a read-only migration-history check, not drift detection for arbitrary manual database edits. The integration suite inspects the actual live catalog against the contract.

M2 choices and controlled normalization exceptions are preserved. Cross-row rules (last active admin, verified assignee/team/role, allowed asset changes, refreshed findings, SLA creation snapshot and immutability, creation event minimum, audit append-only permissions) need controlled transactions and restricted service roles in M5/M7. An FK or row check alone does not enforce those policies. The M0 development credential is still privileged, so do not expose this database externally.

## Reproduce verification

Run from the repository root. Start Docker Desktop if needed. First test on the independent disposable PostgreSQL service:

```powershell
python scripts/validate_m1.py
python scripts/validate_m2.py
python scripts/validate_m3.py
docker compose --profile test rm -sf test-db
docker compose --profile test run --rm --build test
```

The test module checks actual database name and version before calling migrations; each fixture transaction rolls back its test data. The isolated test container's tmpfs is disposable. All tests should pass with no skips under the test profile. Do not point test settings at the development database.

Only after the test suite passes, initialize the persistent development database:

```powershell
docker compose up --build -d --wait
docker compose exec app python -m scripts.migrate
docker compose exec app python -m scripts.migrate
docker compose exec app python -m scripts.migrate --check
docker compose exec app python -m scripts.check_env
docker compose exec db psql -U vulndesk_dev -d vulndesk_dev -c "SELECT count(*) AS application_tables FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE';"
```

Expected: six applied names on first run (if fresh), no pending migrations on second run, matching checksums, SELECT 1 pass, 15 public base tables. Existing application data is untouched. Regular down/up preserves development volume. Optional: remove disposable test-db only via `docker compose --profile test rm -sf test-db`. Do not use volume-pruning commands to perform schema setup.

## M3 test matrix

| Area | Runtime assertions in tests/test_db.py |
| --- | --- |
| Catalog | Exact public table/column types and nullability, identity/generated columns, PKs, FK actions, check names, unique-index flags |
| Migration | Reapply/checksum history; simulated failed batch rolls back preceding DDL and ledger; changed digest refused |
| Version | 19 parser cases, 15 matching cases including unsupported strings and exact/open/closed/unbounded boundaries; array shape constraints |
| Public catalog | CVE/CWE/EPSS dates/domains; canonical vector shape; duplicate nullable intervals rejected |
| Operational | Email/username and team uniqueness, user membership, password shape, asset criticality and IP, generated version, finding identity, active-ticket restriction, event payload and actor/assignee FKs |
| Retention | Asset/CVE cascade only without protected references; ticket/event history prevents parent deletion; referenced identifier updates rejected |
| Views | Unknown/critical severity and latest EPSS row, including missing EPSS |

The original six M0 tests remain unchanged. The M3 database suite is opt-in via VULNDESK_REQUIRE_DB=1 (set by the Docker test profile) and otherwise skips database-dependent tests.

## Recorded source validation

```text
PASS: six explicit SQL migrations, 15 base tables, 20 FKs, 9 uniqueness rules; contract source consistency
PASS: generated version function precedes table; constraints and read views present; no DROP/TRUNCATE/DELETE statements
PASS: Python source compiles; 17 M3 PostgreSQL test functions present (including parameterized cases)
M3 source validation passed. Live PostgreSQL tests still required.
```

M1 and M2 offline regression checks also passed.

## Recorded Windows Docker runtime evidence — 2026-12-27

Implementation commit: `7db1a7fca7ba66e258d6c21ef6d47000b4573f32` (PR #5). The project owner reported all three static validators passing and the following isolated integration suite output:

```text
Container vulndesk-test-db-1 Healthy
......................................................... [100%]
57 passed in 0.78s
```

The development app and database containers both reported healthy. Explicit migrations then produced:

```text
Applied: 001_initial_schema.sql
Applied: 002_users_and_roles.sql
Applied: 003_vulnerability_data.sql
Applied: 004_findings_and_assets.sql
Applied: 005_indexes_and_constraints.sql
Applied: 007_read_views.sql
Schema migrations complete.
No pending migrations; checksums match.
All migrations applied; checksums match.
```

| Acceptance check | Observed result |
| --- | --- |
| M0–M3 automated tests (includes live schema introspection and constraint tests) | 57 passed, no failures or skips |
| Development build and service readiness | Both containers healthy |
| Initial development migration | Six applied successfully |
| Repeated migration | No pending migrations; checksums match |
| Explicit migration history check | All migrations applied; checksums match |

This establishes M3 acceptance for the core schema and migration runner. A separate development `SELECT count(*)` and `scripts.check_env` output were not included in the supplied terminal log; the isolated test suite performed the live catalog and connectivity assertions. Authorization/RLS, importer verification and complete workflow enforcement remain later milestones.

References: [PostgreSQL 16 CREATE TABLE](https://www.postgresql.org/docs/16/sql-createtable.html), [array functions](https://www.postgresql.org/docs/16/functions-array.html), [constraints](https://www.postgresql.org/docs/16/ddl-constraints.html), [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document).
