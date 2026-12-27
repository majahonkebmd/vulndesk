"""M7 integration: real restricted connections, transaction races and HTTP routes."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
import os
import secrets
from threading import Barrier

import psycopg
import pytest
from argon2 import PasswordHasher

from app import create_app, db
from app.auth import digest
from app.repositories import workflow
from scripts import migrate
from scripts.provision_web import provision

pytestmark=pytest.mark.skipif(os.getenv("VULNDESK_REQUIRE_DB")!="1",reason="Requires isolated PostgreSQL test profile.")
NOW=datetime(2026,1,1,tzinfo=timezone.utc)


def scalar(c,sql,params=()):
    return c.execute(sql,params).fetchone()[0]


@pytest.fixture(scope="module",autouse=True)
def migrations():
    assert os.getenv("DB_NAME")=="vulndesk_test"
    with db.connect() as c:
        assert scalar(c,"SELECT current_database()")=="vulndesk_test"
        c.rollback()
        migrate.apply_migrations(c)
        provision(c,os.environ["VULNDESK_WEB_DB_PASSWORD"])


def web_connect():
    return psycopg.connect(host=os.environ["DB_HOST"],port=os.environ.get("DB_PORT","5432"),
        dbname="vulndesk_test",user="vulndesk_web",password=os.environ["VULNDESK_WEB_DB_PASSWORD"])


def actor(c,token):
    c.execute("SELECT set_config('vulndesk.session_digest',%s,true)",(digest(token) if token else "",))


def reject(c,sql,params=(),state="42501"):
    with pytest.raises(psycopg.Error) as caught:
        with c.transaction():
            c.execute(sql,params)
    assert caught.value.sqlstate==state


@pytest.fixture
def fx(migrations):
    prefix="m7_"+secrets.token_hex(4)
    hash_=PasswordHasher(time_cost=1,memory_cost=8192,parallelism=1).hash("m7-test-only-password")
    users,tokens={},{}
    cves=[f"CVE-2026-76543210{i}" for i in range(6)]
    with db.connect() as c:
        blue=scalar(c,"INSERT INTO team(name) VALUES (%s) RETURNING team_id",(prefix+"_blue",))
        green=scalar(c,"INSERT INTO team(name) VALUES (%s) RETURNING team_id",(prefix+"_green",))
        for name,role,team,active in [
            ("admin","admin",None,True),("a","analyst",blue,True),("b","analyst",blue,True),
            ("viewer","viewer",blue,True),("green","analyst",green,True),("pending","pending",None,True),
            ("inactive","analyst",blue,False)]:
            uid=scalar(c,"INSERT INTO app_user(username,password_hash,role,team_id,is_active) VALUES (%s,%s,%s,%s,%s) RETURNING user_id",
                (prefix+"_"+name,hash_,role,team,active))
            users[name]=uid
            token=secrets.token_hex(32);tokens[name]=token
            c.execute("INSERT INTO vulndesk_auth.web_session(token_digest,user_id) VALUES (%s,%s)",(digest(token),uid))
        vendor=scalar(c,"INSERT INTO vendor(name) VALUES (%s) RETURNING vendor_id",(prefix,))
        p=scalar(c,"INSERT INTO product(vendor_id,name) VALUES (%s,'Numeric') RETURNING product_id",(vendor,))
        q=scalar(c,"INSERT INTO product(vendor_id,name) VALUES (%s,'Unsupported') RETURNING product_id",(vendor,))
        assets=[]
        for label,team,crit,version in [("main",blue,3,"01.0.0"),("other",blue,5,"2.0"),("green",green,4,"1")]:
            a=scalar(c,"INSERT INTO asset(team_id,hostname,environment,criticality) VALUES (%s,%s,'prod',%s) RETURNING asset_id",(team,prefix+"_"+label,crit))
            assets.append(a)
            c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,%s)",(a,p,version))
        c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'1'),(%s,%s,'1.0-beta'),(%s,%s,'unknown')",(assets[0],p,assets[0],p,assets[0],q))
        for i,cve in enumerate(cves):
            c.execute("INSERT INTO vulnerability(cve_id,published_at,modified_at,description,cvss_score) VALUES (%s,%s,%s,%s,%s)",
                (cve,NOW,NOW,prefix+" fictional "+str(i),[4.5,9.5,None,9.5,9.5,None][i]))
        # A: overlapping ranges, exact and exclusive upper endpoint. B/D/E exact.
        for i in (0,1,3,4):
            c.execute("INSERT INTO vuln_affected_product(cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive) VALUES (%s,%s,ARRAY[1]::bigint[],true,ARRAY[1]::bigint[],true)",(cves[i],p))
        c.execute("INSERT INTO vuln_affected_product(cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive) VALUES (%s,%s,ARRAY[1]::bigint[],true,ARRAY[2]::bigint[],false)",(cves[0],p))
        c.execute("INSERT INTO vuln_affected_product(cve_id,product_id) VALUES (%s,%s),(%s,%s)",(cves[2],p,cves[5],q))
        c.execute("INSERT INTO kev_entry(cve_id,date_added) VALUES (%s,'2026-01-01')",(cves[0],))
        c.execute("INSERT INTO epss_score(cve_id,score_date,epss,percentile) VALUES (%s,'2026-01-01',0.1,0.2),(%s,'2026-01-02',0.8,0.9),(%s,'2026-01-02',0.2,0.3),(%s,'2026-01-02',0.8,0.9)",
            (cves[1],cves[1],cves[3],cves[4]))
    try:
        yield dict(prefix=prefix,blue=blue,green=green,users=users,tokens=tokens,assets=assets,cves=cves,p=p,q=q)
    finally:
        with db.connect() as c:
            c.execute("""DELETE FROM ticket_event WHERE ticket_id IN (SELECT t.ticket_id FROM ticket t JOIN finding f ON f.finding_id=t.finding_id WHERE f.asset_id=ANY(%s))""",(assets,))
            c.execute("DELETE FROM ticket WHERE finding_id IN (SELECT finding_id FROM finding WHERE asset_id=ANY(%s))",(assets,))
            c.execute("DELETE FROM asset WHERE team_id IN (%s,%s)",(blue,green))
            c.execute("DELETE FROM vulnerability WHERE cve_id=ANY(%s)",(cves,))
            c.execute("DELETE FROM product WHERE product_id IN (%s,%s)",(p,q))
            c.execute("DELETE FROM vendor WHERE vendor_id=%s",(vendor,))
            c.execute("DELETE FROM app_user WHERE left(username,%s)=%s",(len(prefix),prefix))
            c.execute("DELETE FROM team WHERE team_id IN (%s,%s)",(blue,green))


def refresh(fx,role="a",team=None):
    with web_connect() as c:
        actor(c,fx["tokens"][role])
        return c.execute("SELECT * FROM vulndesk_workflow.refresh_team(%s)",(team or fx["blue"],)).fetchone()


def main_finding(fx,index=0):
    with db.connect() as c:
        return scalar(c,"SELECT finding_id FROM finding WHERE asset_id=%s AND cve_id=%s",(fx["assets"][0],fx["cves"][index]))


def create(fx,finding,priority=1,role="a"):
    with web_connect() as c:
        actor(c,fx["tokens"][role])
        return scalar(c,"SELECT vulndesk_workflow.create_ticket(%s,%s)",(finding,priority))


def action(fx,ticket,name,role="a",assignee=None,note=None,resolution=None):
    with web_connect() as c:
        actor(c,fx["tokens"][role])
        c.execute("SELECT vulndesk_workflow.move_ticket(%s,%s,%s,%s,%s)",(ticket,name,assignee,note,resolution))


def error_action(fx,ticket,name,code,role="a",assignee=None,note=None,resolution=None):
    with pytest.raises(psycopg.Error) as caught:
        action(fx,ticket,name,role,assignee,note,resolution)
    assert caught.value.sqlstate==code


def snapshot(fx):
    with db.connect() as c:
        return c.execute("SELECT finding_id,asset_id,cve_id,status,current_match,first_seen,last_seen,last_checked_at FROM finding WHERE asset_id=ANY(%s) ORDER BY finding_id",(fx["assets"],)).fetchall()


def test_refresh_dedup_boundaries_unknown_and_repeat(fx):
    assert refresh(fx)==(6,0,2)
    before=snapshot(fx)
    assert len(before)==6
    assert {row[2] for row in before if row[1]==fx["assets"][0]}==set(fx["cves"][:5])
    assert {row[2] for row in before if row[1]==fx["assets"][1]}=={fx["cves"][2]}
    assert all(row[4] for row in before)
    assert refresh(fx)==(6,0,2)
    after=snapshot(fx)
    assert len(after)==len(before)
    for old,new in zip(before,after):
        assert old[:6]==new[:6] and new[6]>=old[6] and new[7]>=old[7]
    with db.connect() as c:
        c.execute("DELETE FROM asset_software WHERE asset_id=%s AND version_norm IS NOT NULL",(fx["assets"][0],))
    assert refresh(fx)==(1,5,2)
    current=snapshot(fx)
    for old,new in zip(after,current):
        if old[1]==fx["assets"][0]:
            assert not new[4] and old[5:7]==new[5:7] and new[7]>=old[7]
    with db.connect() as c:
        c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'1.0')",(fx["assets"][0],fx["p"]))
    assert refresh(fx)==(6,0,2)
    assert len(snapshot(fx))==6


def test_risk_order_and_team_read_scope(fx):
    refresh(fx)
    refresh(fx,"green",fx["green"])
    with web_connect() as c:
        actor(c,fx["tokens"]["viewer"])
        result=workflow.find_results(c,dict(team_id=None,status="",severity="",current="yes",q=""),1)
        rows=result.rows
        assert result.total==6 and all(r["team_id"]==fx["blue"] for r in rows)
        assert rows[0]["cve_id"]==fx["cves"][0] # KEV beats higher score
        assert {rows[1]["cve_id"],rows[2]["cve_id"]}=={fx["cves"][1],fx["cves"][4]}
        assert rows[1]["finding_id"]<rows[2]["finding_id"] and rows[1]["epss"]==rows[2]["epss"]
        assert rows[3]["cve_id"]==fx["cves"][3]
        assert rows[-2]["cvss_score"] is None and rows[-2]["criticality"]==5
        assert rows[-1]["cvss_score"] is None and rows[-1]["criticality"]==3
        actor(c,fx["tokens"]["admin"])
        assert scalar(c,"SELECT count(*) FROM finding_risk")==11
        actor(c,fx["tokens"]["pending"])
        assert scalar(c,"SELECT count(*) FROM finding_risk")==0
    # A high-score record without EPSS sorts after known EPSS at equal CVSS.
    with db.connect() as c:
        c.execute("UPDATE vulnerability SET cvss_score=9.5 WHERE cve_id=%s",(fx["cves"][5],))
        c.execute("INSERT INTO vuln_affected_product(cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive) VALUES (%s,%s,ARRAY[1]::bigint[],true,ARRAY[1]::bigint[],true)",(fx["cves"][5],fx["p"]))
    refresh(fx)
    with web_connect() as c:
        actor(c,fx["tokens"]["viewer"])
        rows=workflow.find_results(c,dict(team_id=None,status="",severity="",current="yes",q=""),1).rows
        assert rows[4]["cve_id"]==fx["cves"][5] and rows[4]["epss"] is None


@pytest.mark.parametrize("priority,days",[(1,7),(2,14),(3,30),(4,90)])
def test_ticket_creation_and_sla(fx,priority,days):
    refresh(fx)
    finding=main_finding(fx)
    ticket=create(fx,finding,priority)
    with db.connect() as c:
        row=c.execute("SELECT status,assignee_id,priority,due_date,created_at,created_by FROM ticket WHERE ticket_id=%s",(ticket,)).fetchone()
        assert row[:3]==("open",None,priority)
        assert row[3]==row[4].astimezone(timezone.utc).date()+timedelta(days=days)
        assert row[5]==fx["users"]["a"]
        assert c.execute("SELECT event_type,actor_id,new_status FROM ticket_event WHERE ticket_id=%s",(ticket,)).fetchall()==[("created",fx["users"]["a"],"open")]
    with web_connect() as c:
        actor(c,fx["tokens"]["b"])
        reject(c,"SELECT vulndesk_workflow.create_ticket(%s,1)",(finding,),"23505")


def test_concurrent_claim_one_winner(fx):
    refresh(fx);ticket=create(fx,main_finding(fx))
    start=Barrier(2)
    def claim(role):
        start.wait(timeout=10)
        try:
            action(fx,ticket,"claim",role)
            return role,"ok"
        except psycopg.Error as exc:
            return role,exc.sqlstate
    with ThreadPoolExecutor(max_workers=2) as pool:
        result=list(pool.map(claim,["a","b"]))
    assert sorted(code for _,code in result)==["VD001","ok"]
    winner=next(role for role,code in result if code=="ok")
    with db.connect() as c:
        assert c.execute("SELECT status,assignee_id FROM ticket WHERE ticket_id=%s",(ticket,)).fetchone()==("claimed",fx["users"][winner])
        assert c.execute("SELECT event_type,actor_id,new_assignee_id FROM ticket_event WHERE ticket_id=%s ORDER BY created_at,event_id",(ticket,)).fetchall()==[
            ("created",fx["users"]["a"],None),("claimed",fx["users"][winner],fx["users"][winner])]


def test_claim_races_admin_deactivation(fx):
    refresh(fx);ticket=create(fx,main_finding(fx))
    barrier=Barrier(2)
    def concurrent(task):
        barrier.wait(timeout=10)
        try:
            if task=="claim":
                action(fx,ticket,"claim")
            else:
                with web_connect() as c:
                    actor(c,fx["tokens"]["admin"])
                    c.execute("SELECT vulndesk_auth.admin_change_user(%s,'analyst',%s,false)",(fx["users"]["a"],fx["blue"]))
            return task,"ok"
        except psycopg.Error as exc:
            return task,exc.sqlstate
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcome=dict(pool.map(concurrent,["claim","deactivate"]))
    with db.connect() as c:
        status=scalar(c,"SELECT status FROM ticket WHERE ticket_id=%s",(ticket,))
        active=scalar(c,"SELECT is_active FROM app_user WHERE user_id=%s",(fx["users"]["a"],))
    if outcome["claim"]=="ok":
        assert outcome["deactivate"]=="23514" and status=="claimed" and active
    else:
        assert outcome=={"claim":"42501","deactivate":"ok"} and status=="open" and not active


def test_full_lifecycle_fixed_reexposure_and_history(fx):
    refresh(fx);finding=main_finding(fx);ticket=create(fx,finding,2)
    error_action(fx,ticket,"start","42501","a") # not assignee yet
    action(fx,ticket,"claim")
    error_action(fx,ticket,"start","42501","b")
    action(fx,ticket,"start")
    error_action(fx,ticket,"resolve","VD004")
    action(fx,ticket,"resolve",note="reviewed")
    action(fx,ticket,"return",note="needs more work")
    action(fx,ticket,"resolve",note="ready for closure")
    error_action(fx,ticket,"close","VD002",note="verify",resolution="fixed")
    with db.connect() as c:
        c.execute("DELETE FROM asset_software WHERE asset_id=%s AND version_norm IS NOT NULL",(fx["assets"][0],))
    refresh(fx)
    # A stale recorded no-match cannot close after inventory is changed again.
    with db.connect() as c:
        c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'1.0')",(fx["assets"][0],fx["p"]))
    error_action(fx,ticket,"close","VD002",note="verify",resolution="fixed")
    with db.connect() as c:
        c.execute("DELETE FROM asset_software WHERE asset_id=%s AND version_norm IS NOT NULL",(fx["assets"][0],))
    refresh(fx)
    action(fx,ticket,"close",note="Reviewed installed versions and remediation evidence.",resolution="fixed")
    action(fx,ticket,"comment","b",note="Historical review")
    error_action(fx,ticket,"start","VD001")
    with db.connect() as c:
        assert c.execute("SELECT status,resolution,closed_at IS NOT NULL FROM ticket WHERE ticket_id=%s",(ticket,)).fetchone()==("closed","fixed",True)
        assert c.execute("SELECT status,current_match FROM finding WHERE finding_id=%s",(finding,)).fetchone()==("fixed",False)
        first=scalar(c,"SELECT first_seen FROM finding WHERE finding_id=%s",(finding,))
        events=c.execute("SELECT event_type,old_status,new_status FROM ticket_event WHERE ticket_id=%s ORDER BY created_at,event_id",(ticket,)).fetchall()
        assert events==[("created",None,"open"),("claimed","open","claimed"),("status_changed","claimed","in_progress"),
          ("status_changed","in_progress","resolved"),("status_changed","resolved","in_progress"),
          ("status_changed","in_progress","resolved"),("status_changed","resolved","closed"),("comment",None,None)]
        c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'1.0')",(fx["assets"][0],fx["p"]))
    refresh(fx)
    with db.connect() as c:
        assert c.execute("SELECT status,current_match,first_seen FROM finding WHERE finding_id=%s",(finding,)).fetchone()==("open",True,first)
        assert scalar(c,"SELECT status FROM ticket WHERE ticket_id=%s",(ticket,))=="closed"
        assert scalar(c,"SELECT count(*) FROM ticket WHERE finding_id=%s",(finding,))==1
    assert create(fx,finding)!=ticket


def test_admin_assignment_reassignment_eligibility_and_accepted_risk(fx):
    refresh(fx);finding=main_finding(fx);ticket=create(fx,finding)
    error_action(fx,ticket,"claim","42501","admin")
    error_action(fx,ticket,"assign","42501","a",assignee=fx["users"]["b"])
    for who in ("viewer","green","inactive"):
        error_action(fx,ticket,"assign","VD003","admin",assignee=fx["users"][who])
    action(fx,ticket,"assign","admin",assignee=fx["users"]["a"])
    with web_connect() as c:
        actor(c,fx["tokens"]["admin"])
        reject(c,"SELECT vulndesk_auth.admin_change_user(%s,'analyst',%s,false)",(fx["users"]["a"],fx["blue"]),"23514")
    action(fx,ticket,"reassign","admin",assignee=fx["users"]["b"])
    error_action(fx,ticket,"reassign","VD001","admin",assignee=fx["users"]["b"])
    with web_connect() as c:
        actor(c,fx["tokens"]["admin"])
        c.execute("SELECT vulndesk_auth.admin_change_user(%s,'analyst',%s,false)",(fx["users"]["a"],fx["blue"]))
    error_action(fx,ticket,"comment","42501","a",note="blocked")
    action(fx,ticket,"start","b")
    action(fx,ticket,"resolve","b",note="Reviewed")
    error_action(fx,ticket,"close","42501","b",note="risk",resolution="accepted_risk")
    action(fx,ticket,"close","admin",note="Administrator accepted documented residual risk.",resolution="accepted_risk")
    refresh(fx,"b")
    with db.connect() as c:
        assert c.execute("SELECT status,current_match FROM finding WHERE finding_id=%s",(finding,)).fetchone()==("accepted_risk",True)
        assert c.execute("SELECT actor_id,old_assignee_id,new_assignee_id FROM ticket_event WHERE ticket_id=%s AND event_type='reassigned'",(ticket,)).fetchone()==(fx["users"]["admin"],fx["users"]["a"],fx["users"]["b"])


def test_scope_and_append_only_direct_sql(fx):
    refresh(fx);finding=main_finding(fx);ticket=create(fx,finding)
    for role in (None,"viewer","pending","inactive","green"):
        with web_connect() as c:
            actor(c,fx["tokens"][role] if role else None)
            reject(c,"SELECT vulndesk_workflow.refresh_team(%s)",(fx["blue"],))
            reject(c,"SELECT vulndesk_workflow.create_ticket(%s,1)",(finding,))
            reject(c,"SELECT vulndesk_workflow.move_ticket(%s,'comment',NULL,'x',NULL)",(ticket,))
            if role!="viewer":
                assert scalar(c,"SELECT count(*) FROM ticket WHERE ticket_id=%s",(ticket,))==0
                assert scalar(c,"SELECT count(*) FROM vulndesk_workflow.ticket_people(%s)",(ticket,))==0
    with web_connect() as c:
        actor(c,fx["tokens"]["a"])
        reject(c,"SELECT * FROM vulndesk_workflow.team_matches(%s)",(fx["blue"],))
        reject(c,"UPDATE finding SET status='fixed'")
        reject(c,"UPDATE ticket SET status='closed'")
        reject(c,"INSERT INTO ticket_event(ticket_id,actor_id,event_type,note) VALUES (%s,%s,'comment','forged')",(ticket,fx["users"]["a"]))
        reject(c,"UPDATE ticket_event SET note='forged'")
        reject(c,"DELETE FROM ticket_event")
        assert scalar(c,"SELECT count(*) FROM vulndesk_workflow.eligible_analysts(%s)",(fx["blue"],))==0


def test_audit_failure_rolls_back_ticket_and_finding(fx):
    refresh(fx);finding=main_finding(fx);ticket=create(fx,finding)
    with db.connect() as c:
        c.execute("""CREATE FUNCTION vulndesk_workflow.test_fail_audit() RETURNS trigger LANGUAGE plpgsql
           AS $$BEGIN IF NEW.note='FORCED_TEST_FAILURE' THEN RAISE EXCEPTION 'test failure'; END IF; RETURN NEW; END;$$""")
        c.execute("CREATE TRIGGER m7_test_fail_audit BEFORE INSERT ON ticket_event FOR EACH ROW EXECUTE FUNCTION vulndesk_workflow.test_fail_audit()")
    try:
        error_action(fx,ticket,"claim","P0001",note="FORCED_TEST_FAILURE")
        with db.connect() as c:
            assert c.execute("SELECT status,assignee_id FROM ticket WHERE ticket_id=%s",(ticket,)).fetchone()==("open",None)
            assert scalar(c,"SELECT status FROM finding WHERE finding_id=%s",(finding,))=="open"
            assert scalar(c,"SELECT count(*) FROM ticket_event WHERE ticket_id=%s",(ticket,))==1
    finally:
        with db.connect() as c:
            c.execute("DROP TRIGGER m7_test_fail_audit ON ticket_event")
            c.execute("DROP FUNCTION vulndesk_workflow.test_fail_audit()")


def test_http_workflow_and_read_only_viewer(fx,monkeypatch):
    monkeypatch.setattr(db,"connect_web",web_connect)
    client=create_app({"TESTING":True,"SECRET_KEY":secrets.token_hex(32)}).test_client()
    def sign_in(role):
        with client.session_transaction() as s:
            s.clear();s["token"]=fx["tokens"][role];s["csrf"]="m7-test-csrf"
    def post(url,**fields):
        return client.post(url,data={"csrf_token":"m7-test-csrf",**fields})
    assert client.get("/findings/").status_code==302
    sign_in("pending");assert client.get("/tickets/").status_code==403
    sign_in("a")
    assert client.post("/findings/refresh").status_code==400
    assert post("/findings/refresh",team_id=fx["green"]).status_code==404
    assert post("/findings/refresh").status_code==303
    finding=main_finding(fx)
    assert client.get("/findings/").status_code==200
    assert client.get(f"/findings/{finding}").status_code==200
    response=post(f"/findings/{finding}/ticket",priority="1")
    assert response.status_code==303
    url=response.headers["Location"]
    assert b"Claim ticket" in client.get(url).data
    assert post(url+"/action",action="claim").status_code==303
    assert post(url+"/action",action="start").status_code==303
    assert post(url+"/action",action="resolve",note="").status_code==400
    assert post(url+"/action",action="comment",note="<review>").status_code==303
    assert b"&lt;review&gt;" in client.get(url).data
    assert client.get("/tickets/").status_code==200
    sign_in("viewer")
    body=client.get(url).data
    assert b"Audit history" in body and b"Add comment" not in body
    assert post(url+"/action",action="comment",note="not permitted").status_code==403
    sign_in("green")
    assert client.get(url).status_code==404
    assert client.get(f"/findings/{finding}").status_code==404
