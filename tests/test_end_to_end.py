"""M8 real PostgreSQL end-to-end HTTP workflow, from registration to audit."""
import os
import secrets

import pytest

from app import create_app, db
from test_m7_workflow import fx, migrations, scalar, web_connect

pytestmark = pytest.mark.skipif(os.getenv("VULNDESK_REQUIRE_DB") != "1",
                                reason="Requires isolated PostgreSQL test profile.")


def test_registration_approval_inventory_matching_and_remediation(fx, monkeypatch):
    monkeypatch.setattr(db, "connect_web", web_connect)
    app = create_app({"TESTING": True, "SECRET_KEY": secrets.token_hex(32)})
    client, admin = app.test_client(), app.test_client()
    password = "m8-test-only-password"
    username = fx["prefix"] + "_new"

    def post(browser, url, **fields):
        with browser.session_transaction() as session:
            csrf = session["csrf"]
        return browser.post(url, data={"csrf_token": csrf, **fields})

    assert client.get("/register").status_code == 200
    assert post(client, "/register", username=username, password=password, confirmation=password).status_code == 200
    assert post(client, "/login", username=username, password=password).status_code == 303
    assert b"Awaiting approval" in client.get("/").data
    assert client.get("/dashboard/").status_code == 403
    assert post(client, "/logout").status_code == 303

    assert admin.get("/login").status_code == 200
    assert post(admin, "/login", username=fx["prefix"] + "_admin", password="m7-test-only-password").status_code == 303
    with db.connect() as conn:
        user = scalar(conn, "SELECT user_id FROM app_user WHERE username=%s", (username,))
    assert post(admin, f"/admin/users/{user}", role="analyst", active="true", team_id=fx["blue"]).status_code == 303
    assert client.get("/login").status_code == 200
    assert post(client, "/login", username=username, password=password).status_code == 303
    assert client.get("/dashboard/").status_code == 200

    asset_result = post(client, "/assets/new", hostname=fx["prefix"] + "_e2e", environment="dev", criticality="4")
    assert asset_result.status_code == 303
    asset_url = asset_result.headers["Location"]
    asset = int(asset_url.rstrip("/").split("/")[-1])
    # Existing fixture deletes all team assets and explicitly removes ticket history for this new asset.
    fx["assets"].append(asset)
    assert post(client, asset_url + "/edit", hostname=fx["prefix"] + "_e2e", environment="prod", criticality="5").status_code == 303
    assert post(client, asset_url + "/software/new", product_id=fx["p"], version_text="1.0").status_code == 303
    assert b"1.0" in client.get(asset_url).data
    assert client.get("/catalog/?q=" + fx["cves"][0]).status_code == 200
    assert post(client, "/findings/refresh").status_code == 303
    with db.connect() as conn:
        finding = scalar(conn, "SELECT finding_id FROM finding WHERE asset_id=%s AND cve_id=%s", (asset, fx["cves"][0]))
    assert f"/findings/{finding}".encode() in client.get("/dashboard/").data

    result = post(client, f"/findings/{finding}/ticket", priority="1")
    assert result.status_code == 303
    ticket_url = result.headers["Location"]
    assert post(client, ticket_url + "/action", action="claim").status_code == 303
    assert post(client, ticket_url + "/action", action="start").status_code == 303
    assert post(client, asset_url + "/software/edit", old_product_id=fx["p"], old_version_text="1.0",
                product_id=fx["p"], version_text="2.0").status_code == 303
    assert post(client, "/findings/refresh").status_code == 303
    assert post(client, ticket_url + "/action", action="resolve", note="Verified version update").status_code == 303
    assert post(client, ticket_url + "/action", action="close", note="Reviewed remediation evidence", resolution="fixed").status_code == 303
    history = client.get(ticket_url)
    assert history.status_code == 200 and b"Audit history" in history.data and b"Reviewed remediation evidence" in history.data
    ticket = int(ticket_url.rsplit("/", 1)[1])
    with db.connect() as conn:
        assert conn.execute("SELECT status,resolution FROM ticket WHERE ticket_id=%s", (ticket,)).fetchone() == ("closed", "fixed")
        assert conn.execute("SELECT current_match,status FROM finding WHERE finding_id=%s", (finding,)).fetchone() == (False, "fixed")
        assert scalar(conn, "SELECT count(*) FROM ticket_event WHERE ticket_id=%s", (ticket,)) == 5
    assert b'data-metric="open_tickets">0<' in client.get("/dashboard/").data
    assert client.get("/admin/").status_code == 403
    assert client.get(f"/assets/{fx['assets'][2]}").status_code == 404
    assert post(client, "/logout").status_code == 303
    assert client.get(ticket_url).status_code == 302
