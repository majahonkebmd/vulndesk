"""M0 readiness tests: unit tests plus explicitly enabled PostgreSQL integration."""

import os
from unittest.mock import MagicMock

import psycopg
import pytest

from app import create_app, db


@pytest.fixture
def client():
    return create_app().test_client()


def test_health_when_database_available(client, monkeypatch):
    monkeypatch.setattr(db, "check_connection", lambda: True)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "healthy", "database": "connected"}


def test_health_when_database_unavailable(client, monkeypatch):
    def unavailable():
        raise psycopg.OperationalError("private database error details")

    monkeypatch.setattr(db, "check_connection", unavailable)
    response = client.get("/health")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unhealthy", "database": "unavailable"}
    assert b"private" not in response.data


def test_health_when_configuration_missing(client, monkeypatch):
    monkeypatch.delenv("DB_PASSWORD", raising=False)
    assert client.get("/health").status_code == 503


def test_health_when_port_invalid(client, monkeypatch):
    for key in ("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"):
        monkeypatch.setenv(key, "test-value")
    monkeypatch.setenv("DB_PORT", "invalid-port")
    assert client.get("/health").status_code == 503


def test_database_check_executes_select_one(monkeypatch):
    connection = MagicMock()
    cursor = connection.__enter__().cursor().__enter__()
    cursor.fetchone.return_value = (1,)
    monkeypatch.setattr(db, "connect", lambda: connection)
    assert db.check_connection() is True
    cursor.execute.assert_called_once_with("SELECT 1")
    connection.__exit__.assert_called_once()


@pytest.mark.skipif(
    os.getenv("VULNDESK_REQUIRE_DB") != "1",
    reason="Live integration requires VULNDESK_REQUIRE_DB=1 and the test database.",
)
def test_health_with_real_postgresql(client):
    assert os.getenv("DB_NAME") == "vulndesk_test", "Use only the test database"
    with db.connect() as conn, conn.cursor() as cursor:
        cursor.execute("SELECT current_database(), current_setting('server_version_num')::int")
        name, version_num = cursor.fetchone()
        assert name == "vulndesk_test"
        assert 160000 <= version_num < 170000
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "healthy", "database": "connected"}
