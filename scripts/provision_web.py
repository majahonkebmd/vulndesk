"""Owner-only migration and restricted web login provisioning (not web startup)."""
import os
import sys

import psycopg
from psycopg import sql

from app import db
from scripts import migrate


def provision(conn, password):
    if len(password) < 32:
        raise ValueError("Web database password must be at least 32 characters.")
    with conn.transaction():
        migrate._check_target(conn)
        migrate._lock(conn)
        role = conn.execute("""
            SELECT rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls,rolinherit
            FROM pg_catalog.pg_roles WHERE rolname='vulndesk_web'
        """).fetchone()
        if role is None or any(role):
            raise ValueError("Restricted web role missing or has unexpected privileges.")
        if conn.execute("""
            SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m
            JOIN pg_catalog.pg_roles r ON r.oid=m.member WHERE r.rolname='vulndesk_web')
        """).fetchone()[0]:
            raise ValueError("Restricted web role has unexpected role memberships.")
        conn.execute(sql.SQL("ALTER ROLE vulndesk_web LOGIN PASSWORD {}").format(sql.Literal(password)))


def main():
    try:
        with db.connect() as conn:
            applied = migrate.apply_migrations(conn)
            for name in applied:
                print("Applied:", name)
            provision(conn, os.environ.get("VULNDESK_WEB_DB_PASSWORD", ""))
        print("All migrations applied; restricted web login provisioned.")
        return 0
    except (psycopg.Error, ValueError, migrate.MigrationError, OSError):
        print("Owner migration or web provisioning failed. Check configuration and migration history locally.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
