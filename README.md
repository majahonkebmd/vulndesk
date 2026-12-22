# VulnDesk

VulnDesk is a database-driven vulnerability management and remediation tracking system for the Database Systems course. It will associate public vulnerability intelligence with fictional software inventories, identify potential matches and track remediation through a relational database. It does not scan live hosts or execute exploits.

## Current milestone: M0 — Environment setup

This milestone provides a Flask application factory, PostgreSQL connectivity, independent development/test environments and automated health checks. The ER model, database tables, seed pipeline, authentication and workflows are intentionally reserved for later milestones.

### Requirements

- Git
- Docker Engine or Docker Desktop with Docker Compose v2
- Python 3.12 (for generating local configuration and optional host-side tests)

### Quick start

From a fresh clone of the repository, run:

```bash
python scripts/setup_env.py
docker compose up --build -d --wait
docker compose ps
docker compose exec app python -m scripts.check_env
```

Visit [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health). The expected response is:

```json
{"database":"connected","status":"healthy"}
```

HTTP 503 means the database is unavailable or the configuration is invalid. No database port is published to the host. The application is bound to loopback for local development.

### Run tests

```bash
docker compose --profile test run --rm --build test
docker compose --profile test rm -sf test-db
```

The test service uses its own PostgreSQL container, database, credentials, network and disposable data directory. It does not use the development database. The integration test requires PostgreSQL 16; without explicit live DB configuration, host-side tests skip it.

To run only the host-side unit tests (optional):

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
```

### Stop the development environment

```bash
docker compose down
```

This preserves the named development database volume. Do not run `docker compose down -v` on a database you want to retain.

### Repository overview

| Path | Responsibility |
| --- | --- |
| `app/` | Flask application and PostgreSQL connectivity |
| `db/` | Schema, seed and SQL query placeholders |
| `scripts/` | Local environment creation and readiness checks |
| `tests/` | Unit and integration tests |
| `docs/` | Database design, implementation and deployment evidence |

See [M0 environment evidence](docs/m0_environment.md) for validation results and known limitations.

### Development security

The generated `.env` file is local-only and ignored by Git and Docker build context. PostgreSQL bootstrap users are privileged for this M0 development scaffold only; M5 must introduce separate restricted service roles and authorization policies before protected application functionality is exposed. The Flask development server is not a production deployment.
