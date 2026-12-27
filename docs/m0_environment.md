# M0 — Environment setup evidence

## Scope and decisions

The existing GitHub repository (main, base commit `0dc363e28da287515a14819bb6d88094702f7ad6`) contained an empty scaffold. Existing future-stage placeholders are retained. M0 adds only configuration, a basic Flask app factory, connection/readiness checks, setup scripts, tests and documentation.

- Python 3.12, Flask and psycopg 3; explicit SQL rather than an ORM.
- PostgreSQL 16 for both environments. The development data directory is a named Docker volume; the test environment uses an independent, transient tmpfs data directory and isolated network.
- Local development only: no public database port; app HTTP port binds to 127.0.0.1.
- Separate passwords generated using Python's cryptographic random generator. A pre-existing .env is never overwritten; .env and database dumps/downloads are ignored by Git.
- Flask and PostgreSQL bootstrap credentials implement environment checks only. Restricted service credentials, database roles and RLS remain M5 work.
- Schema files remain untouched until requirements and design validation; the application startup does not run destructive migrations.

## Verified results — initial native PostgreSQL validation

| Check | Result |
| --- | --- |
| Python version | 3.12.16 |
| Flask version | 3.1.2 |
| psycopg version | 3.2.12 |
| pytest version | 8.4.2 |
| PostgreSQL runtime | 16.2, native temporary instances |
| Package installation | PASS |
| Unit tests | 5 passed; live test skipped without DB opt-in |
| Integration-enabled test run | 6 passed, including real PostgreSQL |
| Developer database SELECT 1 | PASS |
| Separate test database SELECT 1 | PASS |
| Running Flask HTTP readiness | HTTP 200, connected |
| Database stopped | HTTP 503, unavailable |
| Database restarted | HTTP 200, connected |
| Persistence of a probe row across a native PostgreSQL restart | PASS; probe table subsequently dropped |
| Local env generation | PASS; existing file unchanged on repeat; mode 0600 in Linux |
| Compose configuration static checks (YAML, loopback port, networks, storage isolation) | PASS |
| Docker Compose build/start and volume verification | Not run in this workspace; see Windows Docker verification below |

The live tests used password-authenticated PostgreSQL 16.2 instances in separate temporary cluster directories, with TCP restricted to loopback, using binaries bundled in the temporary pgserver 0.1.4 validation tool. The tool is not a VulnDesk runtime dependency. Both temporary instances were stopped and their scratch data removed after testing. This verifies real SQL execution and HTTP behavior, but does not prove Docker Compose or Docker volume behavior.

## Final Windows Docker verification

The developer ran the Compose build, health checks, automated tests and container recreation on Windows using the Linux Docker Desktop engine. These results are based on the terminal output supplied on December 27, 2026.

| Component | Verified version |
| --- | --- |
| Docker Engine | 29.10.2 |
| Docker Compose | v5.8.1 |
| Python (container) | 3.12.16 |
| Flask | 3.1.2 |
| psycopg | 3.2.12 |
| pytest | 8.4.2 |
| PostgreSQL (container) | 16.16 (Debian) |

| Check | Observed result |
| --- | --- |
| Docker engine connectivity | PASS |
| Pull PostgreSQL image and build app image | PASS |
| Development named volume and network creation | PASS |
| Development database and Flask container startup | Both healthy |
| Database connectivity (`SELECT 1`) | PASS, `vulndesk_dev` |
| Application endpoint exposure | 127.0.0.1:8000 only; DB port not published |
| Separate test network and database startup | PASS, test database healthy |
| Automated test suite | 6 passed in 0.26s; repeat: 6 passed in 0.25s |
| Disposable test database removal | PASS |
| Development container/network removal and recreation | PASS; both containers healthy; named volume not removed |
| Database connectivity after recreation | PASS, `SELECT 1` |
| Stored row persistence after Docker recreation | Not independently tested; native PostgreSQL restart probe passed above |

### Reproduction output (selected)

```text
Container vulndesk-db-1     Healthy
Container vulndesk-app-1    Healthy
Database: vulndesk_dev
PostgreSQL: 16.16 (Debian 16.16-1.pgdg13+1)
SELECT 1: PASS
...... [100%]
6 passed in 0.26s
```

After removing the disposable test database, running `docker compose down` (without `-v`) and recreating the development containers, both services reported healthy and the connectivity check again returned `SELECT 1: PASS`.

## Reproduce on Docker-capable development machine

```bash
python scripts/setup_env.py
docker compose up --build -d --wait
docker compose ps
docker compose exec app python -m scripts.check_env
docker compose --profile test run --rm --build test
docker compose --profile test rm -sf test-db
docker compose down
docker compose up -d --wait
docker compose exec app python -m scripts.check_env
```

The health endpoint is `http://127.0.0.1:8000/health`. The application health check already ran automatically during Compose startup; on Windows PowerShell, use `Invoke-RestMethod http://127.0.0.1:8000/health` to inspect its response. Do not remove the development volume.

## Completion status

M0's functional completion gate is satisfied: the implementation was merged in PR #1, the app and database started in Docker, database connectivity passed, all six tests passed, and container recreation succeeded. An actual row-level persistence probe across Docker recreation remains untested; the native PostgreSQL restart probe passed. This limitation is recorded for future schema and deployment testing. The next milestone is M1 — Requirements analysis and conceptual design.
