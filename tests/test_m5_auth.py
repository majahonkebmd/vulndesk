"""M5 real restricted-login, RLS and Flask integration; isolated database only."""
import os
import secrets
from datetime import datetime, timezone

import psycopg
import pytest
from argon2 import PasswordHasher

from app import create_app, db
from app.auth import digest
from scripts import migrate
from scripts.provision_web import provision

pytestmark=pytest.mark.skipif(os.getenv("VULNDESK_REQUIRE_DB")!="1",reason="Requires isolated PostgreSQL test profile.")
PASSWORD="test-only-credential-123"
NOW=datetime(2026,1,1,tzinfo=timezone.utc)


def scalar(c, query, params=()):
    return c.execute(query,params).fetchone()[0]


@pytest.fixture(scope="module",autouse=True)
def migrations():
    assert os.getenv("DB_NAME")=="vulndesk_test"
    with db.connect() as conn:
        assert scalar(conn,"SELECT current_database()")=="vulndesk_test"
        conn.rollback()
        migrate.apply_migrations(conn)
        provision(conn,os.environ["VULNDESK_WEB_DB_PASSWORD"])


def web_connect():
    return psycopg.connect(host=os.environ["DB_HOST"],port=os.environ.get("DB_PORT","5432"),
        dbname="vulndesk_test",user="vulndesk_web",password=os.environ["VULNDESK_WEB_DB_PASSWORD"])


@pytest.fixture
def data(migrations):
    # Committed fixtures: real web login connects separately and cannot see uncommitted owner rows.
    suffix=secrets.token_hex(4)
    prefix="m5_"+suffix
    hash_=PasswordHasher(time_cost=1,memory_cost=8192,parallelism=1).hash(PASSWORD)
    users={}
    usernames={}
    teams=[]
    assets=[]
    findings=[]
    tickets=[]
    tokens={}
    cve="CVE-2026-987654321"
    with db.connect() as c:
        for label in ("blue","green"):
            teams.append(scalar(c,"INSERT INTO team(name) VALUES (%s) RETURNING team_id",(prefix+label,)))
        for label,role,team in [("admin","admin",None),("pending","pending",None),
                ("blue","analyst",teams[0]),("viewer","viewer",teams[0]),
                ("green","analyst",teams[1])]:
            name=prefix+"_"+label
            usernames[label]=name
            users[label]=scalar(c,"INSERT INTO app_user(username,password_hash,role,team_id) VALUES (%s,%s,%s,%s) RETURNING user_id",(name,hash_,role,team))
            token=secrets.token_hex(32)
            tokens[label]=token
            c.execute("INSERT INTO vulndesk_auth.web_session(token_digest,user_id) VALUES (%s,%s)",(digest(token),users[label]))
        vendor=scalar(c,"INSERT INTO vendor(name) VALUES (%s) RETURNING vendor_id",(prefix,))
        product=scalar(c,"INSERT INTO product(vendor_id,name) VALUES (%s,%s) RETURNING product_id",(vendor,prefix))
        c.execute("INSERT INTO vulnerability(cve_id,published_at,modified_at,description) VALUES (%s,%s,%s,'M5 fictional fixture')",(cve,NOW,NOW))
        for index,team in enumerate(teams):
            asset=scalar(c,"INSERT INTO asset(team_id,hostname,environment,criticality) VALUES (%s,%s,'dev',3) RETURNING asset_id",(team,prefix+str(index)))
            assets.append(asset)
            c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'1.0')",(asset,product))
            finding=scalar(c,"INSERT INTO finding(asset_id,cve_id,current_match,first_seen,last_seen,last_checked_at) VALUES (%s,%s,true,%s,%s,%s) RETURNING finding_id",(asset,cve,NOW,NOW,NOW))
            findings.append(finding)
            analyst=users["blue" if index==0 else "green"]
            ticket=scalar(c,"INSERT INTO ticket(finding_id,created_by,assignee_id,priority,status,due_date) VALUES (%s,%s,%s,1,'claimed',CURRENT_DATE+7) RETURNING ticket_id",(finding,analyst,analyst))
            tickets.append(ticket)
            c.execute("INSERT INTO ticket_event(ticket_id,actor_id,event_type,note) VALUES (%s,%s,'comment','fixture')",(ticket,analyst))
    try:
        yield dict(prefix=prefix,users=users,usernames=usernames,teams=teams,assets=assets,findings=findings,
                   tickets=tickets,tokens=tokens,product=product,cve=cve)
    finally:
        with db.connect() as c:
            c.execute("DELETE FROM ticket_event WHERE ticket_id=ANY(%s)",(tickets,))
            c.execute("DELETE FROM ticket WHERE ticket_id=ANY(%s)",(tickets,))
            c.execute("DELETE FROM asset WHERE team_id=ANY(%s)",(teams,))
            c.execute("DELETE FROM vulnerability WHERE cve_id=%s",(cve,))
            c.execute("DELETE FROM product WHERE product_id=%s",(product,))
            c.execute("DELETE FROM vendor WHERE vendor_id=%s",(vendor,))
            c.execute("DELETE FROM app_user WHERE left(username,%s)=%s",(len(prefix),prefix))
            c.execute("DELETE FROM team WHERE left(name,%s)=%s",(len(prefix),prefix))


def set_actor(conn, token):
    conn.execute("SELECT set_config('vulndesk.session_digest',%s,true)",(digest(token) if token else "",))


def reject(c,sql,params=(),state="42501"):
    with pytest.raises(psycopg.Error) as caught:
        with c.transaction():
            c.execute(sql,params)
    assert caught.value.sqlstate==state


def test_restricted_role_and_missing_context(data):
    with web_connect() as c:
        assert scalar(c,"SELECT current_user")=="vulndesk_web"
        assert c.execute("SELECT rolsuper,rolbypassrls,rolcreaterole FROM pg_roles WHERE rolname=current_user").fetchone()==(False,False,False)
        for table in ("team","asset","asset_software","finding","ticket","ticket_event","vulnerability","vulnerability_severity","latest_epss"):
            assert scalar(c,"SELECT count(*) FROM "+table)==0 # fixed trusted test table names
        reject(c,"SELECT password_hash FROM app_user")
        reject(c,"SELECT * FROM vulndesk_auth.web_session")
        reject(c,"SELECT * FROM vulndesk_meta.schema_migration")
        reject(c,"SELECT vulndesk_auth.admin_create_team('forbidden')")
        set_actor(c,data["tokens"]["pending"])
        assert scalar(c,"SELECT count(*) FROM asset")==0
        assert scalar(c,"SELECT count(*) FROM vulnerability")==0


@pytest.mark.parametrize("label,count", [("blue",1),("green",1),("viewer",1),("admin",2)])
def test_scope_on_entire_ownership_chain(data,label,count):
    with web_connect() as c:
        set_actor(c,data["tokens"][label])
        for table in ("team","asset","asset_software","finding","ticket","ticket_event"):
            assert scalar(c,"SELECT count(*) FROM "+table)==count
        assert scalar(c,"SELECT count(*) FROM vulnerability")==1
        if label!="admin":
            foreign=data["assets"][0 if label=="green" else 1]
            assert scalar(c,"SELECT count(*) FROM asset WHERE asset_id=%s",(foreign,))==0
        reject(c,"DELETE FROM ticket_event")
        reject(c,"DELETE FROM vulnerability")
        c.commit()
        assert scalar(c,"SELECT count(*) FROM asset")==0 # transaction-local context cannot bleed


def test_writes_and_team_transfer_denied(data):
    with web_connect() as c:
        set_actor(c,data["tokens"]["viewer"])
        assert c.execute("UPDATE asset SET hostname='viewer_denied'").rowcount==0
        reject(c,"INSERT INTO asset(team_id,hostname,environment,criticality) VALUES (%s,'denied','dev',2)",(data["teams"][0],))
        reject(c,"SELECT vulndesk_auth.admin_delete_user(%s)",(data["users"]["pending"],))
        set_actor(c,data["tokens"]["blue"])
        assert c.execute("UPDATE asset SET hostname='blue_updated' WHERE asset_id=%s",(data["assets"][0],)).rowcount==1
        assert c.execute("UPDATE asset SET hostname='foreign' WHERE asset_id=%s",(data["assets"][1],)).rowcount==0
        reject(c,"UPDATE asset SET team_id=%s WHERE asset_id=%s",(data["teams"][1],data["assets"][0]))
        reject(c,"INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'2.0')",(data["assets"][1],data["product"]))
        assert c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'2.0')",(data["assets"][0],data["product"])).rowcount==1
        reject(c,"UPDATE ticket SET priority=2")
        c.rollback()


def test_admin_integrity(data):
    with web_connect() as c:
        set_actor(c,data["tokens"]["admin"])
        reject(c,"SELECT vulndesk_auth.admin_change_user(%s,'viewer',%s,true)",(data["users"]["admin"],data["teams"][0]),"23514")
        reject(c,"SELECT vulndesk_auth.admin_change_user(%s,'analyst',%s,false)",(data["users"]["blue"],data["teams"][0]),"23514")
        reject(c,"SELECT vulndesk_auth.admin_delete_user(%s)",(data["users"]["blue"],),"23503")
        reject(c,"SELECT vulndesk_auth.admin_delete_team(%s)",(data["teams"][0],),"23503")
        assert scalar(c,"SELECT count(*) FROM vulndesk_auth.admin_users()")==5
        c.execute("SELECT vulndesk_auth.admin_change_user(%s,'viewer',%s,true)",(data["users"]["pending"],data["teams"][1]))
        assert scalar(c,"SELECT role FROM vulndesk_auth.admin_users() WHERE user_id=%s",(data["users"]["pending"],))=="viewer"
        team=scalar(c,"SELECT vulndesk_auth.admin_create_team(%s)",(data["prefix"]+"_empty",))
        c.execute("SELECT vulndesk_auth.admin_rename_team(%s,%s)",(team,data["prefix"]+"_renamed"))
        c.execute("SELECT vulndesk_auth.admin_delete_team(%s)",(team,))
        c.rollback()


@pytest.fixture
def client(monkeypatch,migrations):
    monkeypatch.setattr(db,"connect_web",web_connect)
    return create_app({"TESTING":True,"SECRET_KEY":secrets.token_hex(32)}).test_client()


def post(client,path,fields=None,csrf=True):
    if csrf:
        with client.session_transaction() as session:
            token=session.get("csrf")
        if not token:
            client.get("/login")
            with client.session_transaction() as session:
                token=session["csrf"]
        fields={**(fields or {}),"csrf_token":token}
    return client.post(path,data=fields or {})


def login(client,name,password=PASSWORD):
    return post(client,"/login",{"username":name,"password":password})


def test_registration_pending_and_role_injection(client,data):
    username=data["prefix"]+"_new"
    fields={"username":username,"password":PASSWORD,"confirmation":PASSWORD,
            "role":"admin","team_id":str(data["teams"][0])}
    assert post(client,"/register",fields,csrf=False).status_code==400
    assert post(client,"/register",fields).status_code==200
    with db.connect() as c:
        row=c.execute("SELECT role,team_id,password_hash FROM app_user WHERE username=%s",(username,)).fetchone()
        assert row[:2]==("pending",None) and row[2].startswith("$argon2id$") and PASSWORD not in row[2]
    assert post(client,"/register",{**fields,"username":username.upper()}).status_code==409
    result=login(client,username)
    assert result.status_code==303
    assert "HttpOnly" in result.headers["Set-Cookie"] and "SameSite=Lax" in result.headers["Set-Cookie"]
    assert b"Awaiting approval" in client.get("/").data
    assert client.get("/admin/").status_code==403
    assert post(client,"/admin/teams",{"name":"denied"}).status_code==403


def test_lockout_and_generic_failure(client,data):
    name=data["usernames"]["blue"]
    wrong=login(client,"unknown_m5_user","wrong").data
    assert b"Invalid username or password" in wrong
    for _ in range(5):
        assert b"Invalid username or password" in login(client,name,"wrong").data
    with db.connect() as c:
        assert c.execute("SELECT failed_logins,locked_until>now() FROM app_user WHERE username=%s",(name,)).fetchone()==(5,True)
    assert b"Invalid username or password" in login(client,name).data
    with db.connect() as c:
        c.execute("UPDATE app_user SET locked_until=now()-interval '1 second' WHERE username=%s",(name,))
    assert login(client,name).status_code==303
    with db.connect() as c:
        assert c.execute("SELECT failed_logins,locked_until FROM app_user WHERE username=%s",(name,)).fetchone()==(0,None)


def test_logout_token_revoked_and_expiration(client,data):
    assert login(client,data["usernames"]["viewer"]).status_code==303
    with client.session_transaction() as session:
        token=session["token"]
    assert client.get("/logout").status_code==405
    assert post(client,"/logout",csrf=False).status_code==400
    assert post(client,"/logout").status_code==303
    with web_connect() as c:
        set_actor(c,token)
        assert scalar(c,"SELECT count(*) FROM asset")==0
    assert login(client,data["usernames"]["viewer"]).status_code==303
    with client.session_transaction() as session:
        token=session["token"]
    with db.connect() as c:
        c.execute("UPDATE vulndesk_auth.web_session SET last_seen=now()-interval '31 minutes' WHERE token_digest=%s",(digest(token),))
    assert client.get("/").status_code==302


def test_admin_approval_and_deactivation_route(client,data):
    assert login(client,data["usernames"]["admin"]).status_code==303
    uid=data["users"]["pending"]
    assert client.get("/admin/").status_code==200
    assert post(client,f"/admin/users/{uid}",{"role":"viewer","team_id":str(data["teams"][1]),"active":"true"}).status_code==303
    assert post(client,f"/admin/users/{uid}",{"role":"viewer","team_id":str(data["teams"][1]),"active":"false"}).status_code==303
    with web_connect() as c:
        set_actor(c,data["tokens"]["pending"])
        assert scalar(c,"SELECT count(*) FROM asset")==0
    assert post(client,"/logout").status_code==303
    assert b"Invalid username or password" in login(client,data["usernames"]["pending"]).data


def test_concurrent_failed_attempts_are_atomic(data):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    barrier=Barrier(5)
    name=data["usernames"]["green"]
    def attempt():
        with web_connect() as conn:
            barrier.wait(timeout=10)
            uid,_,active,locked=conn.execute("SELECT * FROM vulndesk_auth.login_record(%s)",(name,)).fetchone()
            assert active and not locked
            assert not scalar(conn,"SELECT vulndesk_auth.finish_login(%s,false,%s)",(uid,""))
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(lambda _:attempt(),range(5)))
    with db.connect() as conn:
        assert conn.execute("SELECT failed_logins,locked_until>now() FROM app_user WHERE username=%s",(name,)).fetchone()==(5,True)


@pytest.mark.parametrize("fields",[
    {"username":"bad-name","password":PASSWORD,"confirmation":PASSWORD},
    {"username":"valid_name","password":"short","confirmation":"short"},
    {"username":"valid_name","password":PASSWORD,"confirmation":"different"},
    {"username":"valid_name","password":PASSWORD,"confirmation":PASSWORD,"email":"invalid"},
])
def test_invalid_registration(client,fields):
    assert post(client,"/register",fields).status_code==400


def test_admin_delete_unreferenced_user_and_team(client,data):
    assert login(client,data["usernames"]["admin"]).status_code==303
    uid=data["users"]["pending"]
    assert post(client,f"/admin/users/{uid}/delete").status_code==303
    assert post(client,"/admin/teams",{"name":data["prefix"]+"_newteam"}).status_code==303
    assert post(client,"/admin/teams",{"name":(data["prefix"]+"_newteam").upper()}).status_code==409
    with db.connect() as conn:
        assert scalar(conn,"SELECT count(*) FROM app_user WHERE user_id=%s",(uid,))==0
        team=scalar(conn,"SELECT team_id FROM team WHERE name=%s",(data["prefix"]+"_newteam",))
    assert post(client,f"/admin/teams/{team}",{"name":data["prefix"]+"_renamed"}).status_code==303
    assert post(client,f"/admin/teams/{team}/delete").status_code==303
