"""Live PostgreSQL M4 tests; fixture catalog is fictional and test-only."""
from copy import deepcopy
import os
from pathlib import Path

import pytest
from argon2 import PasswordHasher

from app import db
from scripts import migrate
from db.seed.bundle import read_bundle
from db.seed.common import DataError
from db.seed.generate_demo_data import USERS
from db.seed.load_data import catalog_counts,load_snapshot

pytestmark=pytest.mark.skipif(os.getenv("VULNDESK_REQUIRE_DB")!="1",reason="Requires isolated PostgreSQL test profile.")
FIXTURE=Path(__file__).resolve().parent/"fixtures/m4"


@pytest.fixture(scope="module",autouse=True)
def migrate_test():
    assert os.getenv("DB_NAME")=="vulndesk_test"
    with db.connect() as conn:
        assert conn.execute("SELECT current_database()").fetchone()==("vulndesk_test",)
        conn.rollback()
        migrate.apply_migrations(conn)


@pytest.fixture
def conn(migrate_test):
    connection=db.connect()
    try:
        assert connection.execute("SELECT current_database()").fetchone()==("vulndesk_test",)
        yield connection
    finally:
        connection.rollback()
        connection.close()


@pytest.fixture
def bundle():
    return read_bundle(FIXTURE/"catalog.json.gz",FIXTURE/"manifest.json")


def demo_hashes():
    # Test-only password and cheaper fixture parameters, never used in the development demo.
    ph=PasswordHasher(time_cost=1,memory_cost=8192,parallelism=1)
    return {name:ph.hash("test-only-fixture-password") for name,_,_ in USERS}


def test_import_and_exact_replay(conn,bundle):
    snapshot,manifest=bundle
    first=load_snapshot(conn,snapshot,manifest)
    assert first["status"]=="imported"
    assert first["counts"]==manifest["counts"]
    replay=load_snapshot(conn,snapshot,manifest)
    assert replay["status"]=="already_imported"
    assert replay["counts"]==first["counts"]
    assert conn.execute("SELECT count(*) FROM vulndesk_meta.seed_import").fetchone()==(1,)
    assert conn.execute("SELECT count(*) FROM vulnerability WHERE cvss_score IS NULL").fetchone()==(2,)


def test_different_manifest_refused(conn,bundle):
    snapshot,manifest=bundle
    load_snapshot(conn,snapshot,manifest)
    changed=deepcopy(manifest);changed["selection"]="different-snapshot"
    with pytest.raises(DataError,match="different catalog"):
        load_snapshot(conn,snapshot,changed)
    assert catalog_counts(conn)==manifest["counts"]


def test_untracked_existing_catalog_refused(conn,bundle):
    conn.execute("INSERT INTO vendor(name) VALUES ('untracked')")
    with pytest.raises(DataError,match="without seed history"):
        load_snapshot(conn,*bundle)
    assert conn.execute("SELECT count(*) FROM vendor").fetchone()==(1,)
    assert conn.execute("SELECT count(*) FROM vulndesk_meta.seed_import").fetchone()==(0,)


def test_failed_demo_rolls_back_all_seed_rows(conn,bundle):
    snapshot,manifest=bundle
    with pytest.raises(DataError,match="Missing demo password hashes"):
        load_snapshot(conn,snapshot,manifest,demo_hashes={})
    assert all(n==0 for n in catalog_counts(conn).values())
    assert conn.execute("SELECT count(*) FROM vulndesk_meta.seed_import").fetchone()==(0,)


def test_demo_matches_and_no_duplicate_or_password_reset(conn,bundle):
    snapshot,manifest=bundle
    first=load_snapshot(conn,snapshot,manifest,demo_hashes=demo_hashes())
    assert first["demo_status"]=="loaded"
    assert first["demo"]["teams"]==2 and first["demo"]["users"]==6 and first["demo"]["assets"]==6
    assert sum(r["actual_match"] for r in first["demo"]["cases"])==2
    assert all(r["expected_match"]==r["actual_match"] for r in first["demo"]["cases"])
    before=conn.execute("SELECT username,password_hash FROM app_user ORDER BY username").fetchall()
    assert all(PasswordHasher().verify(h,"test-only-fixture-password") for _,h in before)
    replay=load_snapshot(conn,snapshot,manifest,demo_hashes=demo_hashes())
    assert replay["demo_status"]=="already_loaded"
    assert conn.execute("SELECT username,password_hash FROM app_user ORDER BY username").fetchall()==before
    for name,count in (("team",2),("app_user",6),("asset",6),("asset_software",6),("finding",0),("ticket",0)):
        assert conn.execute(f"SELECT count(*) FROM {name}").fetchone()==(count,)
