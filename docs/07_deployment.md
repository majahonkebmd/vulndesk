# Development deployment

M0 uses the Docker Compose CLI plugin with independent development and test networks:

- `app` — Python 3.12 and Flask; HTTP available on loopback only.
- `db` — PostgreSQL 16; development data stored in the named `dev_db_data` volume; no published host port.
- `test` / `test-db` — explicit test profile; independent credentials and network; PostgreSQL data stored in disposable tmpfs.

Run `python scripts/setup_env.py` to generate local credentials; it appends missing secrets without overwriting existing .env values. To change the HTTP port, edit APP_PORT in .env and use the corresponding URL.

## Windows setup troubleshooting

Docker Desktop may be installed per-user, so its executable may not be available on PATH in an existing terminal. Locate the executable rather than reinstalling blindly. For a per-user installation at the following path, PowerShell users can run:

```powershell
$dockerBin = "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
if (Test-Path "$dockerBin\docker.exe") {
    $env:Path += ";$dockerBin"
}
docker --version
docker compose version
```

This PATH change affects only the current terminal. Start Docker Desktop and verify that `docker info` reports a running server before building. For a permanent fix, add the verified bin directory to the Windows user PATH and reopen the terminal.

## Startup and verification

```bash
docker compose version
python scripts/setup_env.py
docker compose --profile migrate run --rm --build migrate
docker compose up --build -d --wait
docker compose ps
docker compose exec app python -m scripts.check_env
docker compose --profile migrate run --rm migrate python -m scripts.migrate --check
docker compose --profile test run --rm --build test
```

On PowerShell, inspect the health response with:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

Actual M0 Windows validation: Docker Engine 29.10.2, Compose v5.8.1, PostgreSQL 16.16, both development services healthy and 6 tests passed. See [M0 evidence](m0_environment.md). M3 Windows Docker validation: 57 tests passed in 0.78s; both development services healthy; six migrations applied, rerun was a no-op and checksums matched. See [M3 evidence](m3_schema.md).

## Shutdown and disposable test reset

```bash
docker compose --profile test rm -sf test-db
docker compose down
```

Removing test-db clears only disposable test data. A regular development shutdown leaves the named volume intact. M3 provides an explicit transaction-safe migration runner. The application still does not automatically create or drop tables at startup. No destructive development reset is provided. The test profile automatically migrates only its isolated test database before M3 tests.

If an existing development volume has been initialized, changing the environment password alone does not rotate the database user's stored password. Do not delete a valuable volume to fix credentials. Use PostgreSQL's administrative password rotation process or intentionally initialize a new disposable development environment.

This is strictly a local development environment. M5 introduces restricted web credentials and authentication. See the [M5 upgrade procedure](m5_auth_isolation.md) before upgrading an existing M4 volume. The owner-only migration and seed services remain independent of Flask.

## M4 snapshot import

After passing the test profile, fetch and prepare the public snapshot on the host, verify its compressed bundle/manifest, run the appended seed-metadata migration and use the one-shot read-only seed profile. See [M4 pipeline](m4_data_pipeline.md) for commands and replay acceptance. Do not load the fictional test fixture into development.

M4 runtime result on Windows: 78 tests passed in 0.94s. Migration 008 was applied once, checksums matched, public snapshot loaded (31,677 catalog rows), and a second seed operation reported `already_imported` / `already_loaded`. See [M4 evidence](m4_data_pipeline.md).

M5 runtime result on Windows: **98 passed in 2.21s**; migration 009 applied, all checksums matched, restricted web login provisioned, both development containers healthy and PostgreSQL 16.16 connectivity passed. M6 does not require a new migration or seed import; see [M6 upgrade and test commands](m6_inventory_catalog.md).

M6 runtime result on Windows: **113 passed in 3.43s**; rebuilt app/database healthy, PostgreSQL 16.16 and `SELECT 1: PASS`. No new migration or data import was required.

## M7 upgrade

After verifying the disposable test profile, stop the app and run the explicit owner migration service to append 010. Rebuild the app and verify checksums and connectivity. Existing data, credentials and all preceding migration files are preserved. See [M7 deployment and test commands](m7_remediation_workflow.md).

M7 runtime result on Windows: **129 passed in 4.96s**; migration 010 applied, restricted web login provisioned, all migration checksums matched, both development containers healthy and `SELECT 1: PASS` against PostgreSQL 16.16.

## M8 dashboard verification

M8 changes application code, read-only reporting SQL and tests; no migration is added. Verify the existing migration history, rebuild the application and rerun the full isolated Docker suite. Approved accounts now land on the dashboard; test counts, explicit admin team filters, mobile layout and ticket drill-downs. See [M8 implementation](m8_dashboard_reporting.md) for the commands and [verification evidence](../tests/results/m8_validation.md).

M8 Windows acceptance: **134 passed in 6.22s**, all checksums matched, both development services healthy and PostgreSQL 16.16 connectivity passed.

## M9 performance index and isolated benchmark

After pulling the M9 branch, verify the isolated test profile and apply the new checksum-tracked migration to your existing development database. The index does not change relational constraints or rows; ordinary CREATE INDEX may briefly block writes, so stop the app during the migration.

```powershell
python scripts/validate_m9.py
docker compose --profile test rm -sf test-db
docker compose --profile test run --rm --build test
docker compose stop app
docker compose --profile migrate run --rm --build migrate
docker compose --profile migrate run --rm migrate python -m scripts.migrate --check
docker compose up --build -d --wait
docker compose exec app python -m scripts.check_env
```

For benchmarks, use **only** the disposable `benchmark-db` service and the independent benchmark network. No development/test volume is removed. See the [benchmark protocol](../benchmarks/README.md) for synthetic and verified public-catalog commands and the [evaluation](m9_performance_evaluation.md) for measured results. Do not delete the development volume or rerun data ingestion merely to install an index.

## M10 — Isolated fresh installation and restart acceptance (Windows)

Use the M10 branch after it is pushed. Ensure the verified M4 bundle and manifest are still in `data/processed/`. Run from the repo root. A unique Compose project and port creates **a fresh independent named database volume** while preserving the existing VulnDesk development DB. Do not use `down -v` or delete the real database. If `vulndesk-m10-acceptance` has been used before, choose a fresh unique project name consistently; inspect existing containers/volumes first.

```powershell
python scripts/setup_env.py
$env:APP_PORT = "8001"
$p = "vulndesk-m10-acceptance"
docker compose -p $p --profile migrate run --rm --build migrate
docker compose -p $p up --build -d --wait
docker compose -p $p --profile seed run --rm seed --demo
docker compose -p $p --profile seed run --rm seed
docker compose -p $p --profile migrate run --rm migrate python -m scripts.migrate --check
docker compose -p $p exec app python -m scripts.check_env
docker compose -p $p --profile test run --rm --build test
docker compose -p $p --profile test run --rm test python -m tests.concurrency_demo
```

Open http://127.0.0.1:8001, sign in with a fictional demo analyst and create a new asset named `m10-probe.example.test` (exact spelling, environment dev, criticality 3). Execute the workflow in [demo script](../demo/demo_script.md), leaving this probe asset present. After data-writing actions are finished, perform the read-only before/after snapshot. No real credentials or raw row contents are emitted. Login/session activity is excluded. Do not modify inventory/tickets/accounts during capture and restart.

```powershell
New-Item -ItemType Directory -Force submission
docker compose -p $p --profile migrate run --rm -T migrate python -m scripts.deployment_evidence --probe-hostname m10-probe.example.test | Set-Content -Encoding utf8 submission/persistence-before.json
docker compose -p $p down
docker compose -p $p up --build -d --wait
docker compose -p $p --profile migrate run --rm -T -v "${PWD}/submission:/evidence:ro" migrate python -m scripts.deployment_evidence --probe-hostname m10-probe.example.test --verify /evidence/persistence-before.json | Set-Content -Encoding utf8 submission/windows-persistence.json
Get-Content submission/windows-persistence.json
docker compose -p $p exec app python -m scripts.check_env
```

Check that the result has `"status": "PASS"`, and sign in again to see the probe and audit history. A regular `down`/ `up` must preserve the named volume. Then `docker compose -p $p down` stops only the acceptance project, preserving its data for review. `Remove-Item Env:APP_PORT` restores the default port override behavior. Do not use the acceptance project name for your normal database.

### Local packaging (after final report is committed and Windows acceptance recorded)

The actual public bundle and M9 raw output remain ignored by Git. Package them locally together with **the exact committed HEAD** and passing persistence JSON; package verification refuses a synthetic bundle, incomplete public benchmark output, changed result signatures, missing report, unsafe tracked paths, or a dirty tracked worktree.

```powershell
python -m scripts.package_submission --out submission/VulnDesk_Submission.zip --public-results benchmarks/local-results/20261228T135028133467Z --persistence submission/windows-persistence.json
```

The ZIP contains `vulndesk/` with source, documentation, the final report PDF, tests/fixtures/results, public processed files, public before/after CSV/JSON plans/metadata, and a SHA-256 file manifest. It does not include .env credentials, database volumes, raw downloads, caches or private Git metadata. The demo video is a separate required submission (≤10 minutes). Check the actual e-Learning upload limit and required naming, save a copy and submit only when satisfied. No automated upload or release tag is performed.
