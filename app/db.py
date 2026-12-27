"""PostgreSQL connectivity for the initial environment milestone."""

import os

import psycopg


class DatabaseConfigurationError(ValueError):
    """Raised when required local database settings are absent or invalid."""


def connect() -> psycopg.Connection:
    """Open a short-lived connection without exposing credentials in a URL."""
    required = ("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD")
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise DatabaseConfigurationError(
            "Missing database configuration: " + ", ".join(missing)
        )

    try:
        port = int(os.getenv("DB_PORT", "5432"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError as exc:
        raise DatabaseConfigurationError("Invalid DB_PORT") from exc

    return psycopg.connect(
        host=os.environ["DB_HOST"],
        port=port,
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=3,
    )


def check_connection() -> bool:
    """Verify that PostgreSQL actually accepts and executes a simple query."""
    with connect() as conn, conn.cursor() as cursor:
        cursor.execute("SELECT 1")
        return cursor.fetchone() == (1,)


def connect_web():
    """HTTP traffic must never connect as the migration/seed owner."""
    if os.environ.get("DB_USER") != "vulndesk_web":
        raise DatabaseConfigurationError("Web database role is not configured.")
    return connect()
