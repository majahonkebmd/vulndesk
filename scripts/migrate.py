"""Explicit, transactional PostgreSQL schema migrations (no reset or startup hook)."""
import argparse
from hashlib import sha256
from pathlib import Path

import psycopg

from app import db

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "db" / "schema"
# Do not glob: 006_seed_support.sql is intentionally unused to preserve the applied M3 prefix.
MIGRATIONS = (
    "001_initial_schema.sql",
    "002_users_and_roles.sql",
    "003_vulnerability_data.sql",
    "004_findings_and_assets.sql",
    "005_indexes_and_constraints.sql",
    "007_read_views.sql",
    "008_seed_metadata.sql",
    "009_auth_isolation.sql",
    "010_remediation_workflow.sql",
    "011_performance_indexes.sql",
)
# Constant project-specific lock, shared by migration clients in the same database.
LOCK_KEY = 0x56444D33


class MigrationError(RuntimeError):
    pass


def load_migrations():
    """Normalize checkout line endings so Windows and Linux have the same digest."""
    result = []
    for name in MIGRATIONS:
        sql = (SCHEMA_DIR / name).read_text(encoding="utf-8")
        if not sql.strip():
            raise MigrationError(f"Empty migration: {name}")
        result.append((name, sha256(sql.encode("utf-8")).hexdigest(), sql))
    return result


def verify_history(migrations, applied):
    expected = [(name, digest) for name, digest, _ in migrations]
    if applied != expected[:len(applied)]:
        raise MigrationError("Migration history differs from the expected ordered checksums. "
                             "Restore original migration files or review the database; no changes applied.")
    return migrations[len(applied):]


def _check_target(conn):
    name, version = conn.execute(
        "SELECT current_database(), current_setting('server_version_num')::int"
    ).fetchone()
    if name not in {"vulndesk_dev", "vulndesk_test", "vulndesk_benchmark"}:
        raise MigrationError("Use the dedicated VulnDesk development, test or isolated benchmark database.")
    if not 160000 <= version < 170000:
        raise MigrationError("M3 requires PostgreSQL 16.")


def _lock(conn):
    conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s::bigint)", (LOCK_KEY,))


def _history(conn):
    if conn.execute("SELECT pg_catalog.to_regclass('vulndesk_meta.schema_migration')").fetchone()[0] is None:
        return []
    return conn.execute(
        "SELECT name, checksum FROM vulndesk_meta.schema_migration ORDER BY name"
    ).fetchall()


def apply_migrations(conn, *, benchmark_baseline=False):
    """Apply the pending ordered suffix in one transaction; return applied filenames.

    Pass a fresh idle connection. A failure rolls back the entire pending batch,
    including the migration ledger. Do not edit an applied SQL file.
    """
    if conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
        raise MigrationError("Migrations require a fresh idle connection.")
    migrations = load_migrations()
    with conn.transaction():
        _check_target(conn)
        if benchmark_baseline:
            if conn.execute("SELECT current_database()").fetchone()[0] != "vulndesk_benchmark":
                raise MigrationError("Baseline migration prefix is restricted to vulndesk_benchmark.")
            migrations = migrations[:9]  # M8 baseline; append-only M9 index suffix is withheld.
        _lock(conn)
        conn.execute("SET LOCAL search_path = pg_catalog, public")
        conn.execute("CREATE SCHEMA IF NOT EXISTS vulndesk_meta")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vulndesk_meta.schema_migration (
                name text PRIMARY KEY,
                checksum text NOT NULL,
                applied_at timestamptz NOT NULL DEFAULT now()
            )
        """)
        pending = verify_history(migrations, _history(conn))
        for name, digest, sql in pending:
            # Trusted static repository SQL only; no parameters in multi-statement batch.
            conn.execute(sql, prepare=False)
            conn.execute(
                "INSERT INTO vulndesk_meta.schema_migration (name, checksum) VALUES (%s, %s)",
                (name, digest),
            )
    return [name for name, _, _ in pending]


def pending_migrations(conn):
    """Read-only status check; does not create tables or write the ledger."""
    if conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
        raise MigrationError("Status check requires a fresh idle connection.")
    with conn.transaction():
        _check_target(conn)
        _lock(conn)
        pending = verify_history(load_migrations(), _history(conn))
    return [name for name, _, _ in pending]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Report pending migrations without applying them.")
    args = parser.parse_args()
    try:
        with db.connect() as conn:
            if args.check:
                pending = pending_migrations(conn)
                if pending:
                    print("Pending:", ", ".join(pending))
                    return 1
                print("All migrations applied; checksums match.")
            else:
                applied = apply_migrations(conn)
                for name in applied:
                    print(f"Applied: {name}")
                print("Schema migrations complete." if applied else "No pending migrations; checksums match.")
    except (MigrationError, db.DatabaseConfigurationError, OSError) as exc:
        print(f"Migration failed: {exc}")
        return 1
    except psycopg.Error as exc:
        print(f"Migration failed: {type(exc).__name__} (SQLSTATE {exc.sqlstate or 'unavailable'}). "
              "Pending transaction rolled back; inspect PostgreSQL logs locally.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
