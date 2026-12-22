# Development deployment

M0 uses Docker Compose v2 with independent development and test networks:

- `app` — Python 3.12 and Flask; HTTP available on loopback only.
- `db` — PostgreSQL 16; development data stored in the named `dev_db_data` volume; no published host port.
- `test` / `test-db` — explicit test profile; independent credentials and network; PostgreSQL data stored in disposable tmpfs.

Run `python scripts/setup_env.py` to generate local credentials; it refuses to overwrite an existing .env. To change the HTTP port, edit APP_PORT in .env and use the corresponding URL.

## Startup and verification

```bash
docker compose version
docker compose up --build -d --wait
docker compose ps
docker compose exec app python -m scripts.check_env
docker compose --profile test run --rm --build test
```

## Shutdown and disposable test reset

```bash
docker compose --profile test rm -sf test-db
docker compose down
```

Removing test-db clears only disposable test data. A regular development shutdown leaves the named volume intact. The project does not automatically create or drop application tables in M0; schema initialization is deferred to M3. No destructive development reset is provided in M0.

If an existing development volume has been initialized, changing the environment password alone does not rotate the database user's stored password. Do not delete a valuable volume to fix credentials. Use PostgreSQL's administrative password rotation process or intentionally initialize a new disposable development environment.

The M0 service is strictly a local development environment. Production service roles, authentication, session security, migrations and data seeding will be introduced in subsequent milestones.
