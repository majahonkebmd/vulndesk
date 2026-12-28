"""Offline M8 source checks; the actual report and authorization need PostgreSQL."""
from pathlib import Path
import ast

ROOT = Path(__file__).resolve().parents[1]


def main():
    for directory in ("app", "scripts", "tests"):
        for path in (ROOT / directory).rglob("*.py"):
            compile(path.read_text(encoding="utf-8"), str(path), "exec")
    print("PASS: Python source compiles")
    sql = (ROOT / "db/queries/dashboard.sql").read_text(encoding="utf-8")
    assert sql.count("%s") == 1 and "public.finding_risk" in sql
    assert "GROUP BY severity" in sql and "current_match" in sql
    assert "status <> 'closed'" in sql and "AT TIME ZONE 'UTC'" in sql
    assert sql.count("LIMIT 10") == 2
    assert all(word not in sql.upper().split() for word in ("INSERT", "UPDATE", "DELETE", "GRANT", "ALTER", "DROP"))
    print("PASS: single parameterized read report, one-finding grain, bounded lists and UTC SLA")
    route = (ROOT / "app/routes/dashboard.py").read_text(encoding="utf-8")
    ast.parse(route)
    assert '@require_roles("admin", "analyst", "viewer")' in route
    assert "reports.dashboard(g.conn, team_id)" in route and "abort(404)" in route
    assert (ROOT / "app/templates/dashboard.html").is_file()
    assert (ROOT / "tests/test_dashboard.py").is_file()
    assert (ROOT / "tests/test_end_to_end.py").is_file()
    print("PASS: scoped dashboard route, template and integration test sources")
    print("M8 offline validation passed; live PostgreSQL and browser verification are separate.")


if __name__ == "__main__":
    main()
