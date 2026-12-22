"""Print runtime version evidence and verify the configured PostgreSQL database."""

import platform
from importlib.metadata import version

import psycopg

from app import db


def main() -> int:
    print("Python:", platform.python_version())
    for package in ("Flask", "psycopg", "pytest"):
        print(f"{package}:", version(package))

    try:
        with db.connect() as conn, conn.cursor() as cursor:
            cursor.execute("SELECT 1, current_database(), current_setting('server_version')")
            result = cursor.fetchone()
    except (psycopg.Error, db.DatabaseConfigurationError):
        print("Database connectivity: FAIL")
        return 1

    if result is None or result[0] != 1:
        print("Database connectivity: FAIL")
        return 1

    print("Database:", result[1])
    print("PostgreSQL:", result[2])
    print("SELECT 1: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
