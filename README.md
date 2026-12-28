# VulnDesk

VulnDesk is a database-driven vulnerability management and remediation tracking system for the Database Systems course. It will associate public vulnerability intelligence with fictional software inventories, identify potential matches and track remediation through a relational database. It does not scan live hosts or execute exploits.

## Project status

**M0 — Environment setup: completed and verified.** The Windows Docker build, healthy development containers, PostgreSQL connectivity, six automated tests and container recreation passed. See [the verification evidence](docs/m0_environment.md) for versions, test results and limitations.

**M1 — Requirements analysis and conceptual design: completed and statically validated.** The conceptual model, 14 functional and six non-functional requirements, data dictionary, rendered ER overview and requirement-to-test traceability are merged in PR #3. The design checker passed locally.

**M2 — Relational mapping and normalization: completed, statically validated locally, and merged in PR #4.** The 15-table target includes 20 foreign-key roles, explicit PostgreSQL types and integrity rules, candidate keys and functional-dependency analysis, including documented controlled physical/conditional normalization exceptions.

**M3 — Database schema implementation: implemented, verified on Windows Docker and merged in PR #5.** Six explicitly ordered migrations define the 15 base relations, version functions, integrity rules and initial read views. No migrations run automatically on app startup. See [M3 implementation and verification](docs/m3_schema.md).

**M4 — Public vulnerability data ingestion: implemented and verified on Windows Docker.** All 78 tests passed in 0.94s; the real public catalog contains 8,049 CVEs and 31,677 catalog rows. The two-team fictional demo and exact replay checks passed. See [M4 data pipeline](docs/m4_data_pipeline.md).

**M5 — Authentication and authorization: verified and merged in PR #7.** All 98 Docker tests passed in 2.21s; migration 009 applied, checksums matched, and restricted web connectivity passed. Login, registration, approval, account/team administration, server-side sessions and restricted-role RLS policies. See [M5 implementation](docs/m5_auth_isolation.md).

**M6 — Inventory and vulnerability catalog: verified on Windows Docker and merged in PR #8.** All 113 tests passed in 3.43s; app/database containers healthy and PostgreSQL connectivity passed. Role-scoped inventory CRUD, installed software, filtered/paginated read-only CVE catalog, and detail views. See [M6 implementation](docs/m6_inventory_catalog.md).

**M7 — Findings and remediation workflow: verified on Windows Docker.** All 129 tests passed in 4.96s; migration 010 applied, checksums matched, healthy services and PostgreSQL connectivity passed. Stored-record matching, deterministic risk order, transaction-safe ticket creation/claims/transitions, assignment and append-only audit history. See [M7 implementation](docs/m7_remediation_workflow.md).

**M8 — Dashboard and reporting: implemented and verified on isolated Linux PostgreSQL 16.2.** All 134 tests passed in 13.78s (five new live tests); desktop and phone-width browser smoke checks passed. Role-scoped summary metrics, severity totals, ranked findings, internal SLA and linked ticket drill-downs. Existing migrations unchanged. Windows Docker acceptance also passed: 134 tests in 6.22s; migration checksums matched, both development services healthy, PostgreSQL 16.16 SELECT 1 passed. M8 merged in PR #10. See [M8 implementation](docs/m8_dashboard_reporting.md) and [validation evidence](tests/results/m8_validation.md).

**M9 — Benchmarking and optimization: implemented and locally validated.** All 137 tests passed in 10.90s on isolated Linux PostgreSQL 16.2. Two formal synthetic benchmark experiments preserve exact query results and integrity indexes. The final product-first covering index reduced matching median latency by 32.77%; other query medians did not improve. Indexed HTTP p95: catalog 569.43 ms, dashboard 971.47 ms (possible contention during the dashboard HTTP timing). Rejected EPSS candidate and all raw evidence retained. Windows Docker acceptance **137 passed in 6.16s**; migration 011 and health/checksum checks passed. Public matching 1.338→1.181 ms (11.737% reduction), HTTP p95 873.487/460.248 ms. PR #11 merged. See [evaluation](docs/m9_performance_evaluation.md), [results](tests/results/m9_validation.md) and [benchmark instructions](benchmarks/README.md).

**M10 — Final validation and submission: implemented and locally validated.** 141 tests passed on fresh isolated PostgreSQL 16.2 (14.61s); separate concurrency demo passed; fixture seed and probe persisted through a real server stop/start and exact replay. Final report PDF, editable source, actual screenshot/ER and benchmark figures, demo runbook, fresh Compose acceptance procedure and verified local packaging tool are included. Windows M10 fresh-project/volume acceptance, actual public file package, demo recording and e-Learning submission remain owner actions.

### Submission essentials

- [Final report PDF](docs/report/VulnDesk_Final_Report.pdf) and [editable report source](docs/report/final_report.md)
- [M10 validation record](tests/results/m10_validation.md)
- [Fresh-install and restart acceptance](docs/07_deployment.md#m10--isolated-fresh-installation-and-restart-acceptance-windows)
- [9-minute 30-second demonstration script](demo/demo_script.md)
- [Course submission checklist](docs/submission_checklist.md)

The submission requires program and verified processed data files, related resources, test cases/results, README, analysis/design/final report PDF, and video ≤10 minutes (course deadline Jan 3, 2027). The public bundle/manifest, public raw benchmark output, fresh Windows persistence result and video must be taken from the developer's local machine. No credentials are included. Build the local ZIP from clean committed source using `scripts/package_submission.py` as described in the deployment guide. Ordinary application use remains unchanged.

### Design documentation

- [Requirements analysis](docs/01_requirements.md)
- [Conceptual design and ER diagram](docs/02_conceptual_design.md)
- [Data dictionary](docs/data_dictionary.md)
- [Design decisions](docs/decisions.md)
- [Requirement-to-test traceability](tests/test_cases.md)
- [M1 validation evidence](docs/m1_validation.md)
- [ER-to-relational mapping](docs/03_schema_mapping.md)
- [Functional dependencies and normalization](docs/04_normalization.md)
- [Machine-readable schema contract](docs/schema_contract.json)
- [M2 validation evidence](docs/m2_validation.md)
- [M3 schema and validation](docs/m3_schema.md)
- [M4 pipeline and validation](docs/m4_data_pipeline.md)
- [M5 authentication and isolation](docs/m5_auth_isolation.md)
- [M6 inventory and vulnerability catalog](docs/m6_inventory_catalog.md)
- [M7 matching and remediation workflow](docs/m7_remediation_workflow.md)
- [M8 dashboard and reporting](docs/m8_dashboard_reporting.md)
- [M9 benchmarking and optimization](docs/m9_performance_evaluation.md)
- [Application design](docs/05_app_design.md)
- [Data snapshot instructions](data/README.md)

To verify the design documentation without Docker, run:

```bash
python scripts/validate_m1.py
python scripts/validate_m2.py
python scripts/validate_m3.py
python scripts/validate_m4.py
python scripts/validate_m5.py
python scripts/validate_m6.py
python scripts/validate_m7.py
python scripts/validate_m8.py
python scripts/validate_m9.py
python scripts/validate_m10.py
```

These checks are design-time checks, not database integration tests.

### Requirements

- Git
- Docker Engine or Docker Desktop with the `docker compose` CLI plugin
- Python 3.12 (for generating local configuration and optional host-side tests)

### Quick start

From a fresh clone of the repository, run:

```bash
python scripts/setup_env.py
docker compose --profile migrate run --rm --build migrate
docker compose up --build -d --wait
docker compose ps
docker compose exec app python -m scripts.check_env
docker compose --profile migrate run --rm migrate python -m scripts.migrate --check
```

Visit [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health). The expected response is:

```json
{"database":"connected","status":"healthy"}
```

On Windows PowerShell, check the endpoint with `Invoke-RestMethod http://127.0.0.1:8000/health` (the JSON above is the response, not a command). HTTP 503 means the database is unavailable or the configuration is invalid. No database port is published to the host. The application is bound to loopback for local development.

The migration command is explicit, transactional and checksum-tracked; rerunning is safe with unchanged applied files. It does not delete existing data. The development health endpoint still indicates connectivity, not schema readiness; use the migration check to verify history.

### Run tests

```bash
docker compose --profile test run --rm --build test
docker compose --profile test rm -sf test-db
```

The verified M0 test result was **6 passed**. M3 adds real PostgreSQL schema and catalog tests; the test suite migrates the isolated test database before running the M3 cases. Actual Windows Docker validation: **57 passed in 0.78s**, all six migrations applied, repeat migration was a no-op, and the migration ledger checksums matched. The test service uses its own PostgreSQL container, database, credentials, network and disposable data directory. It does not use the development database. The integration test requires PostgreSQL 16; without explicit live DB configuration, host-side tests skip it.

To run only the host-side unit tests (optional):

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
```

### Load real public catalog data (M4)

Run the fetch and preparation commands on the host. Only the compressed, verified result is used by the one-shot seed service.

```bash
python -m db.seed.fetch_data --sample quarterly --out data/raw/m4
python -m db.seed.prepare_data --raw data/raw/m4 --out data/processed
python -m db.seed.load_data --verify-only --bundle data/processed/catalog.json.gz --manifest data/processed/manifest.json
docker compose --profile migrate run --rm --build migrate
docker compose up --build -d --wait
docker compose --profile seed run --rm --build seed --demo
docker compose --profile seed run --rm seed
```

Run the Docker test profile first. The seed command with `--demo` prompts for a local-only password. Never reuse an important password. Rerunning the same verified snapshot is safe; different snapshots are rejected rather than mixed. Preserve the real bundle and manifest for submission. See the [data guide](data/README.md) for sample coverage and source details.

### Stop the development environment

```bash
docker compose down
```

This preserves the named development database volume. Do not run `docker compose down -v` on a database you want to retain.

### Repository overview

| Path | Responsibility |
| --- | --- |
| `app/` | Flask application and PostgreSQL connectivity |
| `db/` | Versioned schema SQL plus future seed and SQL query placeholders |
| `scripts/` | Local environment creation, migration runner and design/readiness checks |
| `tests/` | Unit and integration tests |
| `docs/` | Database design, implementation and deployment evidence |

See [M0 environment evidence](docs/m0_environment.md) and [M10 final validation](tests/results/m10_validation.md) for environment-specific results and limitations.

### Development security

The generated `.env` file is local-only and ignored by Git and Docker build context. The web service uses a restricted non-owner PostgreSQL login; owner credentials are confined to the migration/seed and separate test services. Sign in at http://127.0.0.1:8000/. The Flask development server is not a production deployment.
