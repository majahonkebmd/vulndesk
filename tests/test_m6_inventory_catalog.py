"""M6 HTTP + real restricted PostgreSQL integration tests on disposable test DB."""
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
NOW=datetime(2026,1,1,tzinfo=timezone.utc)
PASSWORD="m6-test-only-password-123"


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
def fixture(migrations):
    prefix="m6_"+secrets.token_hex(4)
    hash_=PasswordHasher(time_cost=1,memory_cost=8192,parallelism=1).hash(PASSWORD)
    users,tokens={},{}
    teams,assets,products,vendors=[],[],[],[]
    cves=["CVE-2026-876543210","CVE-2026-876543211","CVE-2026-876543212"]
    with db.connect() as c:
        for name in ("blue","green"):
            teams.append(scalar(c,"INSERT INTO team(name) VALUES (%s) RETURNING team_id",(prefix+"_"+name,)))
        for label,role,team in [("admin","admin",None),("pending","pending",None),
            ("blue","analyst",teams[0]),("viewer","viewer",teams[0]),("green","analyst",teams[1])]:
            users[label]=scalar(c,"INSERT INTO app_user(username,password_hash,role,team_id) VALUES (%s,%s,%s,%s) RETURNING user_id",
                (prefix+"_"+label,hash_,role,team))
            token=secrets.token_hex(32)
            tokens[label]=token
            c.execute("INSERT INTO vulndesk_auth.web_session(token_digest,user_id) VALUES (%s,%s)",(digest(token),users[label]))
        for name in ("VendorAlpha","VendorBeta"):
            vendors.append(scalar(c,"INSERT INTO vendor(name) VALUES (%s) RETURNING vendor_id",(prefix+name,)))
        for name,vendor in [("WidgetOne",vendors[0]),("WidgetTwo",vendors[1])]:
            products.append(scalar(c,"INSERT INTO product(vendor_id,name) VALUES (%s,%s) RETURNING product_id",(vendor,name)))
        for i,team in enumerate(teams):
            asset=scalar(c,"INSERT INTO asset(team_id,hostname,ip_address,environment,criticality) VALUES (%s,%s,%s::inet,%s,%s) RETURNING asset_id",
                (team,prefix+("_server_blue" if i==0 else "_server_green"),"192.0.2.10" if i==0 else "2001:db8::1","prod",4))
            assets.append(asset)
            c.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'1.0')",(asset,products[i]))
        for i,cve in enumerate(cves):
            c.execute("INSERT INTO vulnerability(cve_id,published_at,modified_at,description,cvss_score) VALUES (%s,%s,%s,%s,%s)",
                      (cve,NOW,NOW,prefix+" fictional fixture "+str(i),[9.5,None,0][i]))
        c.execute("INSERT INTO cwe(cwe_id,name) VALUES (987650,'M6 first weakness'),(987651,'M6 second weakness')")
        for weakness in (987650,987651):
            c.execute("INSERT INTO vulnerability_cwe(cve_id,cwe_id) VALUES (%s,%s)",(cves[0],weakness))
        # Two ranges for the same product plus a different vendor/product on the same CVE.
        for product,lower,li,upper,ui in [(products[0],[1],True,[2],False),(products[0],[3],True,[3],True),(products[1],None,None,[5],True)]:
            c.execute("INSERT INTO vuln_affected_product(cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive) VALUES (%s,%s,%s,%s,%s,%s)",
                      (cves[0],product,lower,li,upper,ui))
        c.execute("INSERT INTO vuln_affected_product(cve_id,product_id) VALUES (%s,%s)",(cves[1],products[0]))
        c.execute("INSERT INTO kev_entry(cve_id,date_added,due_date,ransomware_use) VALUES (%s,'2026-01-02','2026-02-01',NULL)",(cves[0],))
        c.execute("INSERT INTO epss_score(cve_id,score_date,epss,percentile) VALUES (%s,'2026-01-01',0.1,0.2),(%s,'2026-01-02',0.25,0.9)",(cves[0],cves[0]))
    try:
        yield dict(prefix=prefix,users=users,tokens=tokens,teams=teams,assets=assets,products=products,cves=cves)
    finally:
        with db.connect() as c:
            c.execute("""DELETE FROM ticket_event WHERE ticket_id IN (SELECT t.ticket_id FROM ticket t JOIN finding f ON f.finding_id=t.finding_id JOIN asset a ON a.asset_id=f.asset_id WHERE a.team_id=ANY(%s))""",(teams,))
            c.execute("DELETE FROM ticket WHERE finding_id IN (SELECT f.finding_id FROM finding f JOIN asset a ON a.asset_id=f.asset_id WHERE a.team_id=ANY(%s))",(teams,))
            c.execute("DELETE FROM asset WHERE team_id=ANY(%s)",(teams,))
            c.execute("DELETE FROM vulnerability WHERE cve_id=ANY(%s)",(cves,))
            c.execute("DELETE FROM cwe WHERE cwe_id IN (987650,987651)")
            c.execute("DELETE FROM product WHERE product_id=ANY(%s)",(products,))
            c.execute("DELETE FROM vendor WHERE vendor_id=ANY(%s)",(vendors,))
            c.execute("DELETE FROM app_user WHERE left(username,%s)=%s",(len(prefix),prefix))
            c.execute("DELETE FROM team WHERE team_id=ANY(%s)",(teams,))


@pytest.fixture
def client(monkeypatch,migrations):
    monkeypatch.setattr(db,"connect_web",web_connect)
    return create_app({"TESTING":True,"SECRET_KEY":secrets.token_hex(32)}).test_client()


def sign_in(client,fixture,role):
    with client.session_transaction() as session:
        session.clear()
        session["token"]=fixture["tokens"][role]
        session["csrf"]="m6-test-csrf"


def post(client,url,fields=None):
    return client.post(url,data={"csrf_token":"m6-test-csrf",**(fields or {})})


def asset_fields(name,**extra):
    return {"hostname":name,"ip_address":"192.0.2.1","environment":"dev","criticality":"3",**extra}


def software_fields(product,version,**extra):
    return {"product_id":str(product),"version_text":version,"installed_at":"2026-01-04",**extra}


def test_access_and_team_isolation(client,fixture):
    a,b=fixture["assets"]
    assert client.get("/assets/").status_code==302
    assert client.get("/catalog/").status_code==302
    sign_in(client,fixture,"pending")
    assert client.get("/assets/").status_code==403
    assert client.get("/catalog/").status_code==403
    sign_in(client,fixture,"viewer")
    body=client.get("/assets/").data
    assert b"server_blue" in body and b"server_green" not in body
    assert client.get(f"/assets/{a}").status_code==200
    assert client.get(f"/assets/{b}").status_code==404
    assert client.get("/catalog/").status_code==200
    assert client.get("/assets/new").status_code==403
    assert post(client,f"/assets/{a}/edit",asset_fields("viewer-change")).status_code==403
    assert post(client,f"/assets/{a}/software/new",software_fields(fixture["products"][0],"2")).status_code==403
    sign_in(client,fixture,"blue")
    assert client.get(f"/assets/{b}/edit").status_code==404
    foreign_key={"old_product_id":str(fixture["products"][1]),"old_version_text":"1.0"}
    assert post(client,f"/assets/{b}/software/delete",foreign_key).status_code==404
    assert post(client,f"/assets/{b}/software/edit",software_fields(fixture["products"][1],"2",**foreign_key)).status_code==404
    assert post(client,f"/assets/{b}/delete").status_code==404
    assert post(client,f"/assets/{b}/software/new",software_fields(fixture["products"][0],"3")).status_code==404
    assert client.get("/assets/",query_string={"team_id":fixture["teams"][1]}).status_code==404


def test_asset_crud_and_validation(client,fixture):
    sign_in(client,fixture,"blue")
    name=fixture["prefix"]+"_fresh"
    assert client.post("/assets/new",data=asset_fields(name)).status_code==400
    response=post(client,"/assets/new",asset_fields(name,ip_address="2001:0db8::8"))
    assert response.status_code==303
    url=response.headers["Location"]
    assert b"2001:db8::8" in client.get(url).data
    assert post(client,"/assets/new",asset_fields(name.upper())).status_code==409
    for fields in (asset_fields(" "),asset_fields("x",ip_address="bad"),
                   asset_fields("x",environment="unknown"),asset_fields("x",criticality="9")):
        assert post(client,"/assets/new",fields).status_code==400
    assert post(client,"/assets/new",asset_fields("foreign",team_id=fixture["teams"][1])).status_code==404
    assert post(client,url+"/edit",asset_fields("transfer",team_id=fixture["teams"][1])).status_code==400
    assert post(client,url+"/edit",asset_fields(name+"-renamed")).status_code==303
    assert (name+"-renamed").encode() in client.get(url).data
    assert client.get(url+"/delete").status_code==200
    assert client.get(url).status_code==200 # GET does not mutate
    assert post(client,url+"/delete").status_code==303
    assert client.get(url).status_code==404


def test_admin_explicit_team(client,fixture):
    sign_in(client,fixture,"admin")
    body=client.get("/assets/").data
    assert b"server_blue" in body and b"server_green" in body
    filtered=client.get("/assets/",query_string={"team_id":fixture["teams"][1],"q":"2001:0db8:0:0::1"}).data
    assert b"server_green" in filtered and b"server_blue" not in filtered
    assert post(client,"/assets/new",asset_fields("missing-team")).status_code==400
    response=post(client,"/assets/new",asset_fields(fixture["prefix"]+"_admin",team_id=fixture["teams"][1]))
    assert response.status_code==303
    sign_in(client,fixture,"blue")
    assert client.get(response.headers["Location"]).status_code==404
    sign_in(client,fixture,"green")
    assert client.get(response.headers["Location"]).status_code==200


def test_software_crud_unsupported_and_duplicate(client,fixture):
    sign_in(client,fixture,"blue")
    asset,product=fixture["assets"][0],fixture["products"][0]
    url=f"/assets/{asset}"
    assert post(client,url+"/software/new",software_fields(product,"1.0")).status_code==409
    assert post(client,url+"/software/new",software_fields(2147483647,"8.0")).status_code==409
    assert post(client,url+"/software/new",software_fields(product," ")).status_code==400
    assert post(client,url+"/software/new",software_fields(product,"1.0-beta")).status_code==303
    body=client.get(url).data
    assert b"1.0-beta" in body and b"Unmatchable" in body
    key={"old_product_id":str(product),"old_version_text":"1.0-beta"}
    assert client.get(url+"/software/edit",query_string=key).status_code==200
    assert post(client,url+"/software/edit",software_fields(product,"1.0",**key)).status_code==409
    assert post(client,url+"/software/edit",software_fields(product,"02.00",**key)).status_code==303
    with db.connect() as c:
        assert c.execute("SELECT version_text,version_norm FROM asset_software WHERE asset_id=%s AND version_text='02.00'",(asset,)).fetchone()==("02.00",[2])
    key["old_version_text"]="02.00"
    assert client.get(url+"/software/delete",query_string=key).status_code==200
    assert post(client,url+"/software/delete",key).status_code==303
    assert post(client,url+"/software/delete",key).status_code==404


@pytest.mark.parametrize("status",["open","closed"])
def test_asset_cascade_and_history_restrict(client,fixture,status):
    sign_in(client,fixture,"blue")
    a=fixture["assets"][0]
    cve=fixture["cves"][0]
    with db.connect() as c:
        finding=scalar(c,"INSERT INTO finding(asset_id,cve_id,current_match,first_seen,last_seen,last_checked_at) VALUES (%s,%s,true,%s,%s,%s) RETURNING finding_id",(a,cve,NOW,NOW,NOW))
        if status=="closed":
            ticket=scalar(c,"INSERT INTO ticket(finding_id,created_by,assignee_id,priority,status,due_date,closed_at,resolution) VALUES (%s,%s,%s,1,'closed',CURRENT_DATE,CURRENT_TIMESTAMP,'fixed') RETURNING ticket_id",(finding,fixture["users"]["blue"],fixture["users"]["blue"]))
        else:
            ticket=scalar(c,"INSERT INTO ticket(finding_id,created_by,priority,status,due_date) VALUES (%s,%s,1,'open',CURRENT_DATE) RETURNING ticket_id",(finding,fixture["users"]["blue"]))
    response=post(client,f"/assets/{a}/delete")
    assert response.status_code==409 and b"ticket history" in response.data
    with db.connect() as c:
        assert scalar(c,"SELECT count(*) FROM ticket WHERE ticket_id=%s",(ticket,))==1
        assert scalar(c,"SELECT count(*) FROM finding WHERE finding_id=%s",(finding,))==1
        assert scalar(c,"SELECT count(*) FROM asset_software WHERE asset_id=%s",(a,))==1
        c.execute("DELETE FROM ticket WHERE ticket_id=%s",(ticket,))
    assert post(client,f"/assets/{a}/delete").status_code==303
    with db.connect() as c:
        assert scalar(c,"SELECT count(*) FROM finding WHERE finding_id=%s",(finding,))==0
        assert scalar(c,"SELECT count(*) FROM asset_software WHERE asset_id=%s",(a,))==0


def test_asset_filters_and_pagination(client,fixture):
    sign_in(client,fixture,"blue")
    response=client.get("/assets/",query_string={"q":"192.0.2.10","environment":"prod","criticality":4,"product":"WidgetOne"})
    assert b"server_blue" in response.data and b"server_green" not in response.data
    assert b"No assets match" in client.get("/assets/",query_string={"q":"%_"}).data
    prefix=fixture["prefix"]
    with db.connect() as c:
        for i in range(26):
            c.execute("INSERT INTO asset(team_id,hostname,environment,criticality) VALUES (%s,%s,'dev',1)",(fixture["teams"][0],f"{prefix}_page_{i:02}"))
    page1=client.get("/assets/",query_string={"q":prefix+"_page_","page":1}).data
    page2=client.get("/assets/",query_string={"q":prefix+"_page_","page":2}).data
    assert (prefix+"_page_00").encode() in page1 and (prefix+"_page_25").encode() not in page1
    assert (prefix+"_page_25").encode() in page2 and (prefix+"_page_00").encode() not in page2
    assert b"Page 2 of 2" in page2


def test_catalog_exact_filters_detail_and_unknowns(client,fixture):
    sign_in(client,fixture,"viewer")
    cve,unknown,zero=fixture["cves"]
    body=client.get("/catalog/",query_string={"q":fixture["prefix"],"severity":"critical","kev":"yes","vendor":"VendorAlpha","product":"WidgetOne"}).data
    assert cve.encode() in body and unknown.encode() not in body and b"1 result(s)" in body
    body=client.get("/catalog/",query_string={"vendor":"VendorAlpha","product":"WidgetTwo"}).data
    assert b"No CVEs match" in body # vendor and product must belong to the same criterion
    body=client.get("/catalog/",query_string={"severity":"unknown","kev":"no"}).data
    assert unknown.encode() in body and cve.encode() not in body
    body=client.get("/catalog/"+cve).data
    for expected in ("M6 first weakness","M6 second weakness","≥ 1 and < 2","Exactly 3","2026-01-02","25.0000%","Unknown"):
        # HTML escapes angle brackets.
        assert expected.replace("<","&lt;").encode() in body, expected
    body=client.get("/catalog/"+unknown).data
    assert b"Unknown" in body and b"All versions (explicit supported criterion)" in body
    assert b"0.0" in client.get("/catalog/"+zero).data and b"None" in client.get("/catalog/"+zero).data
    assert client.post("/catalog/"+cve,data={"csrf_token":"m6-test-csrf"}).status_code==405
    assert client.get("/catalog/CVE-2026-999999999").status_code==404
    assert b"No CVEs match" in client.get("/catalog/",query_string={"q":"' OR 1=1 --"}).data


def test_catalog_pagination(client,fixture):
    sign_in(client,fixture,"blue")
    prefix=fixture["prefix"]+"_catalog"
    ids=["CVE-2026-87654"+f"{i:04}" for i in range(26)]
    try:
        with db.connect() as c:
            for cve in ids:
                c.execute("INSERT INTO vulnerability(cve_id,published_at,modified_at,description) VALUES (%s,%s,%s,%s)",(cve,NOW,NOW,prefix))
        page1=client.get("/catalog/",query_string={"q":prefix,"page":1}).data
        page2=client.get("/catalog/",query_string={"q":prefix,"page":2}).data
        assert ids[0].encode() in page1 and ids[-1].encode() not in page1
        assert ids[-1].encode() in page2 and ids[0].encode() not in page2
    finally:
        with db.connect() as c:
            c.execute("DELETE FROM vulnerability WHERE cve_id=ANY(%s)",(ids,))
