"""M3 PostgreSQL integration: real constraints, catalog and migration safety.

The entire module is opt-in and guarded against using the development database.
"""
from datetime import date, datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path

import psycopg
import pytest

from app import db
from scripts import migrate

pytestmark = pytest.mark.skipif(
    os.getenv("VULNDESK_REQUIRE_DB") != "1", reason="Requires isolated PostgreSQL test profile."
)
CONTRACT = Path(__file__).resolve().parents[1] / "docs" / "schema_contract.json"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = datetime(2026, 1, 2, tzinfo=timezone.utc)
DUE = date(2026, 1, 8)
CVE = "CVE-2026-0001"  # fictional fixture, not source intelligence
OTHER_CVE = "CVE-2026-0002"
# Syntactically encoded fixture (not used for authentication; verification belongs to M5).
HASH = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$YWJjZGVmZ2hpamtsbW5vcA"


@pytest.fixture(scope="module", autouse=True)
def migrated_test_database():
    assert os.getenv("DB_NAME") == "vulndesk_test", "Use the isolated test database only"
    with db.connect() as conn:
        assert conn.execute("SELECT current_database()").fetchone() == ("vulndesk_test",)
        conn.rollback()
        migrate.apply_migrations(conn)


@pytest.fixture
def conn(migrated_test_database):
    connection = db.connect()
    try:
        assert connection.execute("SELECT current_database()").fetchone() == ("vulndesk_test",)
        yield connection
    finally:
        connection.rollback()
        connection.close()


def scalar(conn, sql, params=()):
    return conn.execute(sql, params).fetchone()[0]


def rejects(conn, sql, params, state, constraint=None):
    """A savepoint isolates expected errors while keeping fixture rows available."""
    with pytest.raises(psycopg.Error) as caught:
        with conn.transaction():
            conn.execute(sql, params)
    assert caught.value.sqlstate == state
    if constraint:
        assert caught.value.diag.constraint_name == constraint


def add_cve(conn, cve=CVE, score=None, vector=None):
    conn.execute(
        """INSERT INTO vulnerability(cve_id,published_at,modified_at,description,cvss_score,cvss_vector)
           VALUES (%s,%s,%s,'Fictional test fixture',%s,%s)""",
        (cve, NOW, LATER, score, vector),
    )


@pytest.fixture
def catalog(conn):
    vendor = scalar(conn, "INSERT INTO vendor(name) VALUES ('Mock Vendor') RETURNING vendor_id")
    product = scalar(conn, "INSERT INTO product(vendor_id,name) VALUES (%s,'Mock Product') RETURNING product_id", (vendor,))
    add_cve(conn)
    conn.execute("INSERT INTO cwe VALUES (79,'Test weakness')")
    return vendor, product


@pytest.fixture
def operations(conn, catalog):
    team = scalar(conn, "INSERT INTO team(name) VALUES ('Blue') RETURNING team_id")
    other_team = scalar(conn, "INSERT INTO team(name) VALUES ('Green') RETURNING team_id")
    analyst = scalar(conn, "INSERT INTO app_user(username,password_hash,team_id,role) VALUES ('analyst_one',%s,%s,'analyst') RETURNING user_id", (HASH, team))
    second = scalar(conn, "INSERT INTO app_user(username,password_hash,team_id,role) VALUES ('analyst_two',%s,%s,'analyst') RETURNING user_id", (HASH, team))
    asset = scalar(conn, "INSERT INTO asset(team_id,hostname,environment,criticality) VALUES (%s,'server','prod',3) RETURNING asset_id", (team,))
    finding = scalar(conn, """INSERT INTO finding(asset_id,cve_id,current_match,first_seen,last_seen,last_checked_at)
                VALUES (%s,%s,true,%s,%s,%s) RETURNING finding_id""", (asset,CVE,NOW,NOW,LATER))
    return dict(team=team, other_team=other_team, analyst=analyst, second=second, asset=asset, finding=finding,
                vendor=catalog[0], product=catalog[1])


def add_ticket(conn, o, status="open"):
    closed = status == "closed"
    return scalar(conn, """INSERT INTO ticket(finding_id,created_by,assignee_id,priority,status,due_date,created_at,closed_at,resolution)
                 VALUES (%s,%s,%s,1,%s,%s,%s,%s,%s) RETURNING ticket_id""",
                  (o["finding"], o["analyst"], None if status == "open" else o["analyst"], status, DUE, NOW,
                   LATER if closed else None, "fixed" if closed else None))


def table_contract():
    return {t["table"]: t for t in json.loads(CONTRACT.read_text(encoding="utf-8"))["tables"]}


def test_live_schema_matches_contract(conn):
    contract = table_contract()
    rows = conn.execute("""
        SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid,a.atttypmod),
               a.attnotnull, a.attidentity::text, a.attgenerated::text,
               pg_catalog.pg_get_expr(d.adbin,d.adrelid)
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_attribute a ON a.attrelid=c.oid
        LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
        WHERE n.nspname='public' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped
        ORDER BY c.relname,a.attnum
    """).fetchall()
    actual = {}
    for name, column, typ, notnull, identity, generated, default in rows:
        actual.setdefault(name, {})[column] = (
            typ.replace("timestamp with time zone", "timestamptz"), not notnull, identity, generated, default
        )
    assert set(actual) == set(contract)
    for name,t in contract.items():
        assert set(actual[name]) == {c["name"] for c in t["columns"]}
        for c in t["columns"]:
            typ, nullable, identity, generated, default = actual[name][c["name"]]
            assert (typ, nullable) == (c["type"], c["nullable"]), (name,c["name"])
            assert identity == ("a" if c.get("generated") == "GENERATED ALWAYS AS IDENTITY" else "")
            assert generated == ("s" if c["name"] == "version_norm" else "")
            if "default" in c:
                # PostgreSQL may render typed integer literals with explicit casts.
                normalized = default.removesuffix("::text").removesuffix("::smallint")
                if c["default"] == "0":
                    normalized = normalized.strip("'")
                assert normalized == c["default"], (name, c["name"], default)
            elif not generated and not identity:
                assert default is None
    rows = conn.execute("""
        SELECT child.relname, con.contype::text, con.conname, parent.relname,
               ARRAY(SELECT a.attname::text FROM unnest(con.conkey) WITH ORDINALITY AS k(num,ord)
                     JOIN pg_attribute a ON a.attrelid=con.conrelid AND a.attnum=k.num ORDER BY k.ord),
               ARRAY(SELECT a.attname::text FROM unnest(con.confkey) WITH ORDINALITY AS k(num,ord)
                     JOIN pg_attribute a ON a.attrelid=con.confrelid AND a.attnum=k.num ORDER BY k.ord),
               con.confdeltype::text, con.confupdtype::text
        FROM pg_constraint con JOIN pg_class child ON child.oid=con.conrelid
        JOIN pg_namespace n ON n.oid=child.relnamespace
        LEFT JOIN pg_class parent ON parent.oid=con.confrelid
        WHERE n.nspname='public' AND con.contype IN ('p','f','c')
    """).fetchall()
    assert {name: cols for name, kind, _, _, cols, *_ in rows if kind == "p"} == {
        name:t["primary_key"] for name,t in contract.items()
    }
    actions = {"r":"RESTRICT", "c":"CASCADE"}
    actual_fk = {(name,tuple(cols),parent,tuple(refs),actions[delete],actions[update])
                 for name,kind,_,parent,cols,refs,delete,update in rows if kind=="f"}
    expected_fk = {(name,tuple(f["columns"]),f["references"],tuple(f["referenced_columns"]),f["on_delete"],f["on_update"])
                   for name,t in contract.items() for f in t["foreign_keys"]}
    assert actual_fk == expected_fk and len(actual_fk)==20
    actual_checks = {(name,cname) for name,kind,cname,*_ in rows if kind=="c"}
    assert {(name,c["name"]) for name,t in contract.items() for c in t["checks"]} <= actual_checks
    indexes = conn.execute("""
        SELECT tab.relname, idx.relname, i.indnullsnotdistinct, i.indpred IS NOT NULL
        FROM pg_index i JOIN pg_class tab ON tab.oid=i.indrelid
        JOIN pg_class idx ON idx.oid=i.indexrelid JOIN pg_namespace n ON n.oid=tab.relnamespace
        WHERE n.nspname='public' AND i.indisunique AND NOT i.indisprimary AND i.indisvalid
    """).fetchall()
    assert set(indexes) == {(name,r["name"],r["kind"]=="unique_nulls_not_distinct",
                            r["kind"] in {"partial_unique","unique_nonnull"})
                            for name,t in contract.items() for r in t["unique_rules"]}


def test_migration_replay_and_checksums():
    with db.connect() as connection:
        assert migrate.pending_migrations(connection) == []
        assert migrate.apply_migrations(connection) == []
        actual = connection.execute("SELECT name, checksum FROM vulndesk_meta.schema_migration ORDER BY name").fetchall()
        assert actual == [(name,digest) for name,digest,_ in migrate.load_migrations()]


def test_migration_rollback(monkeypatch):
    migrations = migrate.load_migrations()
    def extra(name, sql):
        return name, sha256(sql.encode()).hexdigest(), sql
    monkeypatch.setattr(migrate,"load_migrations",lambda: migrations + [
        extra("008_test_probe.sql", "CREATE TABLE public.m3_rollback_probe(id integer);"),
        extra("009_test_fail.sql", "SELECT * FROM public.m3_nonexistent_table;"),
    ])
    with db.connect() as connection:
        with pytest.raises(psycopg.errors.UndefinedTable):
            migrate.apply_migrations(connection)
        assert scalar(connection,"SELECT to_regclass('public.m3_rollback_probe')") is None
        assert scalar(connection,"SELECT count(*) FROM vulndesk_meta.schema_migration") == len(migrations)


def test_migration_changed_checksum_refused(monkeypatch):
    migrations = migrate.load_migrations()
    name, _, sql = migrations[0]
    monkeypatch.setattr(migrate, "load_migrations", lambda: [(name,"bad-digest",sql)] + migrations[1:])
    with db.connect() as connection:
        with pytest.raises(migrate.MigrationError, match="history differs"):
            migrate.apply_migrations(connection)
        assert scalar(connection,"SELECT count(*) FROM vulndesk_meta.schema_migration") == len(migrations)


@pytest.mark.parametrize("raw,expected", [
    ("0.00",[0]), ("01.002.0",[1,2]), ("1.0.0.0.0.0.0.1",[1,0,0,0,0,0,0,1]),
    ("999999999999999",[999999999999999]), ("1.10",[1,10]),
    ("",None), ("1.2rc1",None), (" 1",None), ("1 ",None), ("1\n",None),
    ("1..2",None), ("1.",None), ("v1",None), ("-1",None), ("1.*",None),
    ("١",None), ("1234567890123456",None), ("1.1.1.1.1.1.1.1.1",None), (None,None),
])
def test_postgresql_parse_version(conn, raw, expected):
    assert scalar(conn,"SELECT public.parse_version(%s::text)",(raw,)) == expected


@pytest.mark.parametrize("raw,lower,li,upper,ui,expected", [
    ("1.1",[1,2],True,[2],False,False), ("1.2.0",[1,2],True,[2],False,True),
    ("1.2",[1,2],False,[2],True,False), ("1.9",[1,2],True,[2],False,True),
    ("2.0",[1,2],True,[2],False,False), ("2.0",[1,2],True,[2],True,True),
    ("2.1",[1,2],True,[2],True,False), ("01.2.0",[1,2],True,[1,2],True,True),
    ("0",None,None,[2],True,True), ("999",[1,2],True,None,None,True),
    ("3",None,None,None,None,True), ("3rc1",None,None,None,None,False),
    ("1.10",[1,2],False,[2],True,True), ("1.2",[1,2],True,[1,2],False,False),
    ("1",None,True,[2],True,False),
])
def test_actual_range_matching(conn,raw,lower,li,upper,ui,expected):
    assert scalar(conn,"SELECT public.version_matches(public.parse_version(%s::text),%s::bigint[],%s,%s::bigint[],%s)",
                  (raw,lower,li,upper,ui)) is expected


def test_casefold_uniqueness_and_fk(conn,catalog):
    vendor,product=catalog
    rejects(conn,"INSERT INTO vendor(name) VALUES ('mock vendor')",(),"23505","vendor_name_ci")
    rejects(conn,"INSERT INTO product(vendor_id,name) VALUES (%s,'MOCK PRODUCT')",(vendor,),"23505","product_vendor_name_ci")
    rejects(conn,"INSERT INTO product(vendor_id,name) VALUES (-1,'Other')",(),"23503")
    rejects(conn,"INSERT INTO vendor(name) VALUES (NULL)",(),"23502")
    rejects(conn,"INSERT INTO vendor(name) VALUES ('   ')",(),"23514","vendor_name_present")
    rejects(conn,"DELETE FROM vendor WHERE vendor_id=%s",(vendor,),"23503")
    rejects(conn,"UPDATE vendor SET vendor_id=DEFAULT WHERE vendor_id=%s",(vendor,),"23503")


@pytest.mark.parametrize("value", ["CVE-invalid","cve-2026-0001","CVE-2026-1"])
def test_invalid_cve(conn,value):
    rejects(conn,"INSERT INTO vulnerability(cve_id,published_at,modified_at,description) VALUES (%s,%s,%s,'test')",
            (value,NOW,LATER),"23514","cve_id_format")


def test_public_catalog_domains(conn,catalog):
    rejects(conn,"UPDATE vulnerability SET cvss_score=10.1 WHERE cve_id=%s",(CVE,),"23514","cvss_score_domain")
    rejects(conn,"UPDATE vulnerability SET cvss_vector='nonsense' WHERE cve_id=%s",(CVE,),"23514","cvss_vector_score_presence")
    rejects(conn,"UPDATE vulnerability SET cvss_score=5,cvss_vector='nonsense' WHERE cve_id=%s",(CVE,),"23514","cvss_vector_score_presence")
    rejects(conn,"UPDATE vulnerability SET modified_at=%s,published_at=%s WHERE cve_id=%s",(NOW,LATER,CVE),"23514","cve_dates")
    rejects(conn,"INSERT INTO epss_score VALUES (%s,'2026-01-01',1.1,0.5)",(CVE,),"23514","epss_probability")
    rejects(conn,"INSERT INTO epss_score VALUES (%s,'2026-01-01',0.1,-0.1)",(CVE,),"23514","epss_percentile")
    rejects(conn,"INSERT INTO kev_entry(cve_id,date_added,due_date) VALUES (%s,'2026-01-02','2026-01-01')",(CVE,),"23514","kev_due_date_order")
    conn.execute("INSERT INTO vulnerability_cwe VALUES (%s,79)",(CVE,))
    rejects(conn,"INSERT INTO vulnerability_cwe VALUES (%s,79)",(CVE,),"23505")
    rejects(conn,"DELETE FROM cwe WHERE cwe_id=79",(),"23503")
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    conn.execute("UPDATE vulnerability SET cvss_score=9.8,cvss_vector=%s WHERE cve_id=%s",(vector,CVE))


def test_affected_range_integrity(conn,catalog):
    _, product=catalog
    base="INSERT INTO vuln_affected_product(cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive) VALUES (%s,%s,%s::bigint[],%s,%s::bigint[],%s)"
    conn.execute(base,(CVE,product,None,None,[2],False))
    rejects(conn,base,(CVE,product,None,None,[2],False),"23505","affected_range_identity")
    rejects(conn,base,(CVE,product,None,True,[2],False),"23514","affected_lower_presence")
    rejects(conn,base,(CVE,product,[3],True,[2],True),"23514","affected_range_order")
    rejects(conn,base,(CVE,product,[2],True,[2],False),"23514","affected_range_order")
    conn.execute(base,(CVE,product,[2],True,[2],True))
    # Malformed vector bounds: empty, multidimensional, non-one-based, null, negative,
    # excessive component, trailing zero. Use unbounded upper to isolate shape errors.
    insert="INSERT INTO vuln_affected_product(cve_id,product_id,ver_from,from_inclusive) VALUES (%s,%s,%s::bigint[],true)"
    for invalid in ("{}","{{1,2},{3,4}}","[0:1]={1,2}","{1,NULL}","{-1}","{1000000000000000}","{1,0}","{1,2,3,4,5,6,7,8,9}"):
        rejects(conn,insert,(CVE,product,invalid),"23514","affected_canonical_bounds")


def test_user_membership_and_email(conn,operations):
    o=operations
    rejects(conn,"INSERT INTO app_user(username,password_hash,role) VALUES ('new_user',%s,'analyst')",(HASH,),"23514","role_team_membership")
    rejects(conn,"INSERT INTO app_user(username,password_hash,team_id,role) VALUES ('new_user',%s,%s,'admin')",(HASH,o["team"]),"23514","role_team_membership")
    rejects(conn,"INSERT INTO app_user(username,password_hash) VALUES ('ANALYST_ONE',%s)",(HASH,),"23505","app_user_username_ci")
    rejects(conn,"INSERT INTO app_user(username,password_hash) VALUES ('foo','plaintext')",(),"23514","password_hash_present")
    conn.execute("INSERT INTO app_user(username,password_hash,email) VALUES ('pending_one',%s,'mail@example.test')",(HASH,))
    rejects(conn,"INSERT INTO app_user(username,password_hash,email) VALUES ('pending_two',%s,'MAIL@example.test')",(HASH,),"23505","app_user_email_ci")
    conn.execute("INSERT INTO app_user(username,password_hash) VALUES ('pending_two',%s)",(HASH,))
    assert scalar(conn,"SELECT count(*) FROM app_user WHERE email IS NULL") == 3
    rejects(conn,"DELETE FROM team WHERE team_id=%s",(o["team"],),"23503")


def test_asset_and_generated_software(conn,operations):
    o=operations
    rejects(conn,"INSERT INTO asset(team_id,hostname,environment,criticality) VALUES (%s,'SERVER','dev',2)",(o["team"],),"23505","asset_team_hostname_ci")
    conn.execute("INSERT INTO asset(team_id,hostname,environment,criticality) VALUES (%s,'SERVER','dev',2)",(o["other_team"],))
    rejects(conn,"UPDATE asset SET criticality=6 WHERE asset_id=%s",(o["asset"],),"23514","asset_criticality")
    rejects(conn,"UPDATE asset SET ip_address='192.0.2.1/24' WHERE asset_id=%s",(o["asset"],),"23514","ip_host_address")
    for raw in ("01.002.0","1.2rc1"):
        conn.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,%s)",(o["asset"],o["product"],raw))
    assert scalar(conn,"SELECT version_norm FROM asset_software WHERE version_text='01.002.0'") == [1,2]
    assert scalar(conn,"SELECT version_norm FROM asset_software WHERE version_text='1.2rc1'") is None
    rejects(conn,"UPDATE asset_software SET version_norm=ARRAY[9]::bigint[] WHERE asset_id=%s",(o["asset"],),"428C9")
    rejects(conn,"DELETE FROM product WHERE product_id=%s",(o["product"],),"23503")


def test_finding_and_history_retention(conn,operations):
    o=operations
    rejects(conn,"INSERT INTO finding(asset_id,cve_id,current_match,first_seen,last_seen,last_checked_at) VALUES (%s,%s,true,%s,%s,%s)",
            (o["asset"],CVE,NOW,NOW,LATER),"23505","finding_asset_cve")
    rejects(conn,"UPDATE finding SET last_seen=%s,last_checked_at=%s WHERE finding_id=%s",(LATER,NOW,o["finding"]),"23514","finding_time_order")
    ticket=add_ticket(conn,o)
    conn.execute("INSERT INTO ticket_event(ticket_id,actor_id,event_type,new_status) VALUES (%s,%s,'created','open')",(ticket,o["analyst"]))
    rejects(conn,"DELETE FROM asset WHERE asset_id=%s",(o["asset"],),"23503")
    rejects(conn,"DELETE FROM vulnerability WHERE cve_id=%s",(CVE,),"23503")
    rejects(conn,"UPDATE vulnerability SET cve_id=%s WHERE cve_id=%s",(OTHER_CVE,CVE),"23503")
    rejects(conn,"DELETE FROM ticket WHERE ticket_id=%s",(ticket,),"23503")
    rejects(conn,"DELETE FROM app_user WHERE user_id=%s",(o["analyst"],),"23503")
    assert scalar(conn,"SELECT count(*) FROM finding WHERE finding_id=%s",(o["finding"],))==1


def test_one_active_ticket_and_local_checks(conn,operations):
    o=operations
    ticket=add_ticket(conn,o)
    rejects(conn,"INSERT INTO ticket(finding_id,created_by,priority,due_date,created_at) VALUES (%s,%s,1,%s,%s)",
            (o["finding"],o["analyst"],DUE,NOW),"23505","one_active_ticket_per_finding")
    add_ticket(conn,o,"closed")
    add_ticket(conn,o,"closed")
    rejects(conn,"UPDATE ticket SET status='claimed' WHERE ticket_id=%s",(ticket,),"23514","ticket_assignee_state")
    rejects(conn,"UPDATE ticket SET resolution='fixed' WHERE ticket_id=%s",(ticket,),"23514","ticket_closed_resolution")
    rejects(conn,"UPDATE ticket SET due_date='2025-12-31' WHERE ticket_id=%s",(ticket,),"23514","ticket_due_date")
    rejects(conn,"UPDATE ticket SET priority=0 WHERE ticket_id=%s",(ticket,),"23514","ticket_priority")
    assert scalar(conn,"SELECT count(*) FROM ticket WHERE finding_id=%s",(o["finding"],))==3


def test_event_payload_and_assignee_fk(conn,operations):
    o=operations
    ticket=add_ticket(conn,o)
    rejects(conn,"INSERT INTO ticket_event(ticket_id,actor_id,event_type) VALUES (%s,%s,'created')",(ticket,o["analyst"]),"23514","event_payload_shape")
    rejects(conn,"INSERT INTO ticket_event(ticket_id,actor_id,event_type,note) VALUES (%s,%s,'comment','   ')",(ticket,o["analyst"]),"23514","event_note")
    rejects(conn,"INSERT INTO ticket_event(ticket_id,actor_id,event_type,old_status,new_status) VALUES (%s,%s,'status_changed','in_progress','resolved')",(ticket,o["analyst"]),"23514","event_payload_shape")
    rejects(conn,"INSERT INTO ticket_event(ticket_id,actor_id,event_type,old_status,new_status,new_assignee_id) VALUES (%s,%s,'claimed','open','claimed',-1)",(ticket,o["analyst"]),"23503")
    conn.execute("INSERT INTO ticket_event(ticket_id,actor_id,event_type,new_status) VALUES (%s,%s,'created','open')",(ticket,o["analyst"]))
    conn.execute("INSERT INTO ticket_event(ticket_id,actor_id,event_type,old_assignee_id,new_assignee_id) VALUES (%s,%s,'reassigned',%s,%s)",(ticket,o["analyst"],o["second"],o["analyst"]))
    rejects(conn,"DELETE FROM app_user WHERE user_id=%s",(o["second"],),"23503")


def test_cascades_without_history(conn,operations):
    o=operations
    conn.execute("INSERT INTO asset_software(asset_id,product_id,version_text) VALUES (%s,%s,'1.0')",(o["asset"],o["product"]))
    conn.execute("DELETE FROM asset WHERE asset_id=%s",(o["asset"],))
    assert scalar(conn,"SELECT count(*) FROM asset_software WHERE asset_id=%s",(o["asset"],))==0
    assert scalar(conn,"SELECT count(*) FROM finding WHERE asset_id=%s",(o["asset"],))==0
    conn.execute("INSERT INTO kev_entry(cve_id,date_added) VALUES (%s,'2026-01-01')",(CVE,))
    conn.execute("INSERT INTO vulnerability_cwe VALUES (%s,79)",(CVE,))
    conn.execute("INSERT INTO epss_score VALUES (%s,'2026-01-01',0.5,0.9)",(CVE,))
    conn.execute("INSERT INTO vuln_affected_product(cve_id,product_id,ver_from,from_inclusive) VALUES (%s,%s,ARRAY[1]::bigint[],true)",(CVE,o["product"]))
    conn.execute("DELETE FROM vulnerability WHERE cve_id=%s",(CVE,))
    for table in ("kev_entry","vulnerability_cwe","epss_score","vuln_affected_product"):
        # Only fixed, local test table names, not user-provided SQL.
        assert scalar(conn,f"SELECT count(*) FROM {table} WHERE cve_id=%s",(CVE,))==0


def test_read_views(conn,catalog):
    add_cve(conn,OTHER_CVE,9.8)
    conn.execute("INSERT INTO epss_score VALUES (%s,'2026-01-01',0.1,0.2),(%s,'2026-01-02',0.2,0.3)",(CVE,CVE))
    assert conn.execute("SELECT cve_id,severity FROM vulnerability_severity ORDER BY cve_id").fetchall()==[(CVE,"unknown"),(OTHER_CVE,"critical")]
    assert conn.execute("SELECT cve_id,score_date FROM latest_epss").fetchall()==[(CVE,date(2026,1,2))]
    assert conn.execute("SELECT v.cve_id,e.score_date FROM vulnerability v LEFT JOIN latest_epss e USING(cve_id) ORDER BY v.cve_id").fetchall()==[(CVE,date(2026,1,2)),(OTHER_CVE,None)]
