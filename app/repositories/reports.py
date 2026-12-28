"""M8 read-only report at the one-finding / one-ticket grain, under existing RLS."""
from pathlib import Path

from psycopg.rows import dict_row

from app.validation import SEVERITIES

DASHBOARD_SQL = (Path(__file__).resolve().parents[2] / "db" / "queries" / "dashboard.sql").read_text(encoding="utf-8")


def dashboard(conn, team_id=None):
    """Single SQL statement: consistent metrics, bounded lists, no owner credentials."""
    with conn.cursor(row_factory=dict_row) as cursor:
        result = cursor.execute(DASHBOARD_SQL, (team_id,)).fetchone()
    counts = result["severity_counts"]
    result["severity_counts"] = {severity: counts.get(severity, 0) for severity in reversed(SEVERITIES)}
    return result
