# M0 — Environment setup evidence

## Scope and decisions

The existing GitHub repository (main, base commit `0dc363e28da287515a14819bb6d88094702f7ad6`) contained an empty scaffold. Existing future-stage placeholders are retained. M0 adds only configuration, a basic Flask app factory, connection/readiness checks, setup scripts, tests and documentation.

- Python 3.12, Flask and psycopg 3; explicit SQL rather than an ORM.
- PostgreSQL 16 for both environments. The development data directory is a named Docker volume; the test environment uses an independent, transient tmpfs data directory and isolated network.
- Local development only: no public database port; app HTTP port binds to 127.0.0.1.
- Separate passwords generated using Python's cryptographic random generator. A pre-existing .env is never overwritten; .env and database dumps/downloads are ignored by Git.
- Flask and PostgreSQL bootstrap credentials implement environment checks only. Restricted service credentials, database roles and RLS remain M5 work.
- Schema files remain untouched until requirements and design validation; the application startup does not run destructive migrations.

## Verified results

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
| Docker Compose build/start and volume verification | NOT RUN — Docker unavailable in test workspace |

The live tests used password-authenticated PostgreSQL 16.2 instances in separate temporary cluster directories, with TCP restricted to loopback, using binaries bundled in the temporary pgserver 0.1.4 validation tool. The tool is not a VulnDesk runtime dependency. Both temporary instances were stopped and their scratch data removed after testing. This verifies real SQL execution and HTTP behavior, but does not prove Docker Compose or Docker volume behavior.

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

The health endpoint is `http://127.0.0.1:8000/health`. Verify the actual results on the development machine before marking the Docker completion gate as passed. Do not remove the development volume. Record Docker and Compose versions after verification.

## Completion status

The implementation is ready for review. Live PostgreSQL and Flask validation passed. Docker-specific verification remains pending. Do not assign the proposed `m0-environment` tag until the milestone gate has been verified and the PR has been reviewed and merged.
