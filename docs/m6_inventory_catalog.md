# M6 — Inventory and vulnerability catalog

**Status:** Implemented and verified on Windows Docker; source validation, six dependency-free field/range tests, Jinja template compilation and eight representative mock-template renders passed in the implementation workspace. The nine new live integration test cases passed on the Windows Docker host. No new SQL migration, package or data import is required; existing applied migrations and M4 catalog are unchanged.

## Scope and acceptance mapping

| Requirement | Implementation |
| --- | --- |
| FR-04 | Asset creation/read/update, explicit target team for admins, analyst team from verified session, hostname/optional IP/environment/criticality validation, no team transfer |
| FR-05 | Software add/edit/remove by composite key; select existing product, preserve original version, optional installation date and generated normalized version or unmatchable label |
| FR-06 | Explicit confirmation before asset deletion; FK-safe cascade of software/unreferenced findings; historic remediation ticket references block entire deletion |
| FR-07 | Literal case-insensitive hostname/IP search and exact canonical IP matching, exact environment/criticality/team filters, installed vendor/product text filter, stable pagination |
| FR-08 | Literal CVE ID/description search, severity and KEV filters, vendor/product criteria on the same affected row; details for source dates, CVSS, CWE, supported bounds, KEV and latest imported dated EPSS |

## Application structure

- `app/validation.py`: pure Python bounded input normalization, host IP validation, domain checks and range labels. Hostname maximum 253 characters, raw version maximum 256, search maximum 200; control characters rejected. Original printable version text is preserved, including whitespace and suffixes. Version normalization remains a PostgreSQL generated column.
- `app/routes/inventory_routes.py` and `app/routes/catalog_routes.py`: route authorization using existing role guards, CSRF via the factory, explicit POST mutations, request transaction rollback. Invisible/wrong-team records return 404. A GET delete confirmation is non-mutating.
- `app/repositories/inventory.py` and `app/repositories/catalog.py`: parameterized SQL on the restricted web connection, joined inventory/catalog, EXISTS subqueries, fixed filters. No query uses user input as a SQL fragment.
- `app/repositories/paging.py`: count then page query, fixed 25 rows, unique order (asset ID, software composite key, CVE ID) and page bound. Counts and list are separate read-committed statements; very recent concurrent changes may shift later pages. Benchmarks and possible query optimization belong to M9.
- Jinja templates and local CSS: inventory list, asset details/forms, software forms/confirmations and CVE list/details. Product selection uses the current ~1,100-product native keyboard-selectable catalog list; a larger data set may need a paginated picker. No client-side scripts or external assets.

## Database and access boundary

Reuse M5 RLS on `asset`, `asset_software`, `team`, and catalog tables/views. Viewers have own-team read only. Analysts cannot see or mutate other teams. Admin creation requires a selected team; the route for an existing asset is scoped by its immutable stored team. All roles except pending can search global public intelligence; catalog writes remain unavailable.

Software uses (asset_id, product_id, version_text), not normalized version as its key. Duplicate keys are rejected by the PK. A supported normalized equivalent does not overwrite another original version. The generated parser only supports the documented numeric dotted subset; an unsupported version is retained and visibly flagged, never broadened. Missing CVSS/EPSS, no imported KEV entry, missing CWEs and no supported affected criteria are displayed distinctly; KEV absence is not evidence of non-exploitation. Bounds preserve inclusive/exclusive endpoints or explicit supported all-versions semantics.

Existing FK restrict protects asset deletions with any ticket references, even closed tickets; if blocked, all cascading effects roll back. Removing software does not erase its asset's finding or remediation history. M7 will handle matching, re-exposure and transaction-safe workflows, not M6.

## Upgrade from verified M5

```powershell
python scripts/validate_m6.py
docker compose --profile test rm -sf test-db
docker compose --profile test run --rm --build test
docker compose up --build -d --wait
docker compose exec app python -m scripts.check_env
docker compose --profile migrate run --rm migrate python -m scripts.migrate --check
```

No migration/seed rerun or volume reset needed after M5. Visit http://127.0.0.1:8000/ and use the existing M4 demo credentials. Open Inventory as demo_blue_analyst, add a fictional asset and software using an existing product, try an unsupported printable version, then edit/remove it. A blue viewer is read-only; a green analyst cannot see blue inventory. Admin can select a target team. Browse CVE catalog and exercise filters, open details, and verify dates/unknown scores. Use disposable fictional demo records, not real company inventory.

## Verification

- M5 baseline: **98 passed in 2.21s** on Windows Docker; verified and merged PR #7.
- M6: six unit tests in `tests/test_m6_validation.py` passed using Python stdlib. All Python compiles; source checks confirm the original migration sequence, route/repository structure and templates. System Jinja parsed all templates and rendered eight pages against mock rows, including escaped CVE description, pagination, decimal scores, and version labels.
- Nine live test cases in `tests/test_m6_inventory_catalog.py`: real restricted web connection, two teams and all roles; CRUD, protected deletion/rollback (open and closed ticket), duplicate/FK/invalid values, filtered lists and 25-row page boundary, multiple affected rows and CWEs without duplication, latest score, zero versus unknown and injection-shaped search. The fixture uses an isolated disposable database and removes its own committed records. All nine live test cases passed in the supplied Windows Docker run.

### Windows Docker verification (2026-12-27)

Implementation commit: `604a5f4181ee81ce23881e666439bb67fa410050`. The supplied terminal output confirms:

- `python scripts/validate_m6.py`: all six tests passed, compile and migration-sequence checks passed.
- Disposable Docker test profile: **113 passed in 3.43s** (98 M5 baseline + 6 M6 unit tests + 9 M6 live cases).
- Rebuilt development app and database containers both healthy.
- `scripts.check_env`: Python 3.12.16, Flask 3.1.2, psycopg 3.2.12, pytest 8.4.2, PostgreSQL 16.16, database `vulndesk_dev`, `SELECT 1: PASS`.

No manual browser demonstration, separate migration-check execution, or performance benchmark is claimed from this output.
