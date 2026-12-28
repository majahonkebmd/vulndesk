"""FR-13: report arithmetic, strict UTC deadline, team scope and drill-downs."""
import os
import secrets

import pytest

from app import create_app, db
from app.repositories import reports
from test_m7_workflow import actor, action, create, fx, main_finding, migrations, refresh, scalar, web_connect

pytestmark = pytest.mark.skipif(os.getenv("VULNDESK_REQUIRE_DB") != "1",
                                reason="Requires isolated PostgreSQL test profile.")


def report(fx, who, team=None):
    with web_connect() as conn:
        actor(conn, fx["tokens"][who] if who else None)
        return reports.dashboard(conn, team)


def test_report_empty_and_scope(fx):
    result = report(fx, "viewer")
    assert result["assets"] == 2
    assert result["current_matches"] == result["open_tickets"] == result["overdue_tickets"] == 0
    assert len(result["severity_counts"]) == 6 and not any(result["severity_counts"].values())
    assert result["top_findings"] == result["overdue_rows"] == []
    for who in (None, "pending", "inactive"):
        assert report(fx, who)["assets"] == 0
    assert report(fx, "viewer", fx["green"])["assets"] == 0


def test_severity_grain_and_deterministic_risk(fx):
    refresh(fx)
    refresh(fx, "green", fx["green"])
    # Multiple CWE links and EPSS snapshots cannot multiply finding rows.
    with db.connect() as conn:
        conn.execute("INSERT INTO cwe(cwe_id,name) VALUES (991001,'M8 fixture'),(991002,'M8 fixture 2')")
        try:
            conn.execute("INSERT INTO vulnerability_cwe(cve_id,cwe_id) VALUES (%s,991001),(%s,991002)",
                         (fx["cves"][1], fx["cves"][1]))
            conn.commit()
            blue = report(fx, "viewer")
            assert blue["current_matches"] == 6
            assert blue["severity_counts"] == dict(critical=3, high=0, medium=1, low=0, none=0, unknown=2)
            assert sum(blue["severity_counts"].values()) == blue["current_matches"]
            assert len(blue["top_findings"]) == 6
            assert blue["top_findings"][0]["cve_id"] == fx["cves"][0]
            assert blue["top_findings"][0]["in_kev"] is True
            assert blue["top_findings"][1]["epss"] == 0.8
            assert all(row["team_name"] == fx["prefix"] + "_blue" for row in blue["top_findings"])
            assert report(fx, "admin")["current_matches"] == 11
            assert len(report(fx, "admin")["top_findings"]) == 10
            assert report(fx, "admin", fx["green"])["current_matches"] == 5
            assert report(fx, "green")["current_matches"] == 5
            assert report(fx, "a", fx["green"])["current_matches"] == 0
        finally:
            conn.execute("DELETE FROM vulnerability_cwe WHERE cwe_id IN (991001,991002)")
            conn.execute("DELETE FROM cwe WHERE cwe_id IN (991001,991002)")


def test_overdue_open_and_noncurrent_ticket_grain(fx):
    refresh(fx)
    overdue = create(fx, main_finding(fx, 0))
    due_today = create(fx, main_finding(fx, 1))
    closed = create(fx, main_finding(fx, 3))
    action(fx, closed, "claim")
    action(fx, closed, "start")
    action(fx, closed, "resolve", note="review complete")
    action(fx, closed, "close", role="admin", note="accepted for test", resolution="accepted_risk")
    # Fixtures set internally consistent historical creation dates, never modify real SLA policy.
    with db.connect() as conn:
        conn.execute("""UPDATE ticket SET created_at=CURRENT_TIMESTAMP-interval '30 days',
                        due_date=(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date-1
                        WHERE ticket_id IN (%s,%s)""", (overdue, closed))
        conn.execute("""UPDATE ticket SET created_at=CURRENT_TIMESTAMP-interval '30 days',
                        due_date=(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date WHERE ticket_id=%s""", (due_today,))
    result = report(fx, "a")
    assert result["open_tickets"] == 2 and result["overdue_tickets"] == 1
    assert [row["ticket_id"] for row in result["overdue_rows"]] == [overdue]
    with db.connect() as conn:
        conn.execute("DELETE FROM asset_software WHERE asset_id=%s AND version_norm IS NOT NULL", (fx["assets"][0],))
    refresh(fx)
    result = report(fx, "a")
    assert result["current_matches"] == 1
    assert result["open_tickets"] == 2 and result["overdue_tickets"] == 1
    assert all(row["finding_id"] != main_finding(fx, 0) for row in result["top_findings"])


def test_dashboard_http_scope_and_filtered_drilldowns(fx, monkeypatch):
    monkeypatch.setattr(db, "connect_web", web_connect)
    client = create_app({"TESTING": True, "SECRET_KEY": secrets.token_hex(32)}).test_client()
    refresh(fx)
    refresh(fx, "green", fx["green"])
    overdue = create(fx, main_finding(fx, 0))
    with db.connect() as conn:
        conn.execute("""UPDATE ticket SET created_at=CURRENT_TIMESTAMP-interval '30 days',
                     due_date=(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date-1 WHERE ticket_id=%s""", (overdue,))

    def sign_in(who):
        with client.session_transaction() as session:
            session.clear()
            session["token"] = fx["tokens"][who]
            session["csrf"] = "m8-test"

    assert client.get("/dashboard/").status_code == 302
    for who, code in (("pending", 403), ("inactive", 302)):
        sign_in(who)
        assert client.get("/dashboard/").status_code == code
    for who in ("a", "viewer"):
        sign_in(who)
        assert client.get("/").headers["Location"].endswith("/dashboard/")
        page = client.get("/dashboard/")
        assert page.status_code == 200
        assert b'data-metric="current_matches">6<' in page.data
        assert b'data-metric="overdue_tickets">1<' in page.data
        assert (fx["prefix"] + "_green").encode() not in page.data
        assert client.get(f"/dashboard/?team_id={fx['green']}").status_code == 404
        assert client.get("/dashboard/?team_id=bad").status_code == 400
        assert client.get("/tickets/?overdue=yes").status_code == 200
        assert b"1 result(s)" in client.get("/tickets/?overdue=yes").data
        assert b"1 result(s)" in client.get("/tickets/?active=yes").data
        assert client.get("/tickets/?overdue=bad").status_code == 400
        assert client.get(f"/findings/?team_id={fx['green']}").status_code == 404
    sign_in("admin")
    assert b'data-metric="current_matches">11<' in client.get("/dashboard/").data
    page = client.get(f"/dashboard/?team_id={fx['green']}")
    assert page.status_code == 200 and b'data-metric="current_matches">5<' in page.data
    assert (fx["prefix"] + "_blue").encode() in page.data  # admin team selector only
    assert (fx["prefix"] + "_main").encode() not in page.data
    assert client.get("/dashboard/?team_id=2147483647").status_code == 404
