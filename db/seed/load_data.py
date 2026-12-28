"""Load a verified local catalog snapshot and optional fictional inventory atomically."""
import argparse
from getpass import getpass
from datetime import date, datetime
from decimal import Decimal
import json
import sys

from .bundle import read_bundle, validate_snapshot
from .common import TABLES, DataError, counts, json_bytes, sha256
from .generate_demo_data import make_demo, USERS

IMPORT_LOCK = 0x56444D34


def catalog_counts(conn):
    # Fixed table names, never user input.
    return {t:conn.execute(f"SELECT count(*) FROM public.{t}").fetchone()[0] for t in TABLES}


def batch(conn,sql,params):
    if params:
        with conn.cursor() as cursor:
            cursor.executemany(sql,params)


def insert_catalog(conn,tables):
    batch(conn,"INSERT INTO public.vendor(name) VALUES (%s)",[(v["name"],) for v in tables["vendor"]])
    vendor_ids={name:id_ for id_,name in conn.execute("SELECT vendor_id,name FROM public.vendor")}
    batch(conn,"INSERT INTO public.product(vendor_id,name) VALUES (%s,%s)",
          [(vendor_ids[r["vendor"]],r["name"]) for r in tables["product"]])
    product_ids={(v,p):id_ for id_,v,p in conn.execute(
        "SELECT p.product_id,v.name,p.name FROM public.product p JOIN public.vendor v USING(vendor_id)")}
    batch(conn,"""INSERT INTO public.vulnerability(cve_id,published_at,modified_at,description,cvss_score,cvss_vector)
          VALUES (%s,%s,%s,%s,%s,%s)""",
          [(r["cve_id"],datetime.fromisoformat(r["published_at"]),datetime.fromisoformat(r["modified_at"]),
            r["description"],Decimal(r["cvss_score"]) if r["cvss_score"] is not None else None,r["cvss_vector"])
           for r in tables["vulnerability"]])
    batch(conn,"INSERT INTO public.cwe(cwe_id,name) VALUES (%s,%s)",
          [(r["cwe_id"],r["name"]) for r in tables["cwe"]])
    batch(conn,"INSERT INTO public.vulnerability_cwe(cve_id,cwe_id) VALUES (%s,%s)",
          [(r["cve_id"],r["cwe_id"]) for r in tables["vulnerability_cwe"]])
    batch(conn,"INSERT INTO public.kev_entry(cve_id,date_added,due_date,ransomware_use) VALUES (%s,%s,%s,%s)",
          [(r["cve_id"],date.fromisoformat(r["date_added"]),date.fromisoformat(r["due_date"]) if r["due_date"] else None,
            r["ransomware_use"]) for r in tables["kev_entry"]])
    batch(conn,"""INSERT INTO public.vuln_affected_product(cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive)
          VALUES (%s,%s,%s::bigint[],%s,%s::bigint[],%s)""",
          [(r["cve_id"],product_ids[r["vendor"],r["product"]],r["ver_from"],r["from_inclusive"],
            r["ver_until"],r["until_inclusive"]) for r in tables["vuln_affected_product"]])
    batch(conn,"INSERT INTO public.epss_score(cve_id,score_date,epss,percentile) VALUES (%s,%s,%s,%s)",
          [(r["cve_id"],date.fromisoformat(r["score_date"]),Decimal(r["epss"]),Decimal(r["percentile"])) for r in tables["epss_score"]])


def insert_demo(conn,tables,hashes):
    """Insert only new fictional identities; on collision fail instead of editing users."""
    from psycopg.types.json import Jsonb
    demo=make_demo(tables)
    if set(hashes)!={u[0] for u in demo["users"]}:
        raise DataError("Missing demo password hashes.")
    teams={}
    for name in demo["teams"]:
        teams[name]=conn.execute("INSERT INTO public.team(name) VALUES (%s) RETURNING team_id",(name,)).fetchone()[0]
    for username,team,role in demo["users"]:
        conn.execute("INSERT INTO public.app_user(username,password_hash,team_id,role) VALUES (%s,%s,%s,%s)",
                     (username,hashes[username],teams.get(team),role))
    results=[]
    for a in demo["assets"]:
        asset=conn.execute("""INSERT INTO public.asset(team_id,hostname,environment,criticality)
                           VALUES (%s,%s,%s,%s) RETURNING asset_id""",
                           (teams[a["team"]],a["hostname"],a["environment"],a["criticality"])).fetchone()[0]
        product=conn.execute("""SELECT product_id FROM public.product p JOIN public.vendor v USING(vendor_id)
                               WHERE v.name=%s AND p.name=%s""",(a["vendor"],a["product"])).fetchone()[0]
        conn.execute("INSERT INTO public.asset_software(asset_id,product_id,version_text) VALUES (%s,%s,%s)",
                     (asset,product,a["version"]))
        actual=conn.execute("""SELECT EXISTS (
            SELECT 1 FROM public.asset_software s JOIN public.vuln_affected_product ap USING(product_id)
            WHERE s.asset_id=%s AND ap.cve_id=%s
              AND public.version_matches(s.version_norm,ap.ver_from,ap.from_inclusive,ap.ver_until,ap.until_inclusive)
        )""",(asset,demo["reference_cve"])).fetchone()[0]
        if actual is not a["expected_match"]:
            raise DataError("Demo reference match disagrees with live PostgreSQL predicate.")
        results.append({"hostname":a["hostname"],"version":a["version"],"expected_match":a["expected_match"],"actual_match":actual})
    summary={"teams":len(teams),"users":len(demo["users"]),"assets":len(demo["assets"]),
             "software":len(demo["assets"]),"reference_cve":demo["reference_cve"],
             "reference_product":demo["reference_product"],"cases":results}
    conn.execute("UPDATE vulndesk_meta.seed_import SET demo_loaded=true,demo_summary=%s",(Jsonb(summary),))
    return summary


def load_snapshot(conn,snapshot,manifest,*,demo_hashes=None):
    """Apply within a transaction; direct caller must supply a previously verified bundle."""
    from psycopg.types.json import Jsonb
    tables=validate_snapshot(snapshot,manifest)
    if sha256(json_bytes(snapshot))!=manifest["content_sha256"]:
        raise DataError("Snapshot content differs from its manifest.")
    digest=sha256(json_bytes(manifest))
    with conn.transaction():
        name,version=conn.execute("SELECT current_database(),current_setting('server_version_num')::int").fetchone()
        if name not in {"vulndesk_dev","vulndesk_test","vulndesk_benchmark"} or not 160000<=version<170000:
            raise DataError("Use only the dedicated PostgreSQL 16 VulnDesk database.")
        if snapshot["kind"]=="synthetic" and name!="vulndesk_test":
            raise DataError("Synthetic catalog fixtures are permitted only in vulndesk_test.")
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s::bigint)",(IMPORT_LOCK,))
        previous=conn.execute("SELECT bundle_sha256,manifest_sha256,demo_loaded,demo_summary FROM vulndesk_meta.seed_import").fetchone()
        expected=counts(tables)
        if previous is None:
            if any(catalog_counts(conn).values()):
                raise DataError("Catalog already contains data without seed history; refusing to combine snapshots.")
            insert_catalog(conn,tables)
            conn.execute("""INSERT INTO vulndesk_meta.seed_import(bundle_sha256,manifest_sha256,kind,manifest)
                           VALUES (%s,%s,%s,%s)""",(manifest["bundle_sha256"],digest,snapshot["kind"],Jsonb(manifest)))
            status="imported"
        else:
            if previous[0]!=manifest["bundle_sha256"] or previous[1]!=digest:
                raise DataError("A different catalog snapshot is already recorded; refusing a mixed catalog.")
            status="already_imported"
        actual=catalog_counts(conn)
        if actual!=expected:
            raise DataError("Live public catalog row counts differ from the verified bundle.")
        demo_status="not_requested"
        demo_summary=None
        if previous is not None and previous[2]:
            demo_status="already_loaded"
            demo_summary=previous[3]
        elif demo_hashes is not None:
            demo_summary=insert_demo(conn,tables,demo_hashes)
            demo_status="loaded"
    return {"status":status,"kind":snapshot["kind"],"bundle_sha256":manifest["bundle_sha256"],
            "counts":actual,"demo_status":demo_status,"demo":demo_summary}


def prompt_hashes():
    from argon2 import PasswordHasher
    if not sys.stdin.isatty():
        raise DataError("Demo password requires an interactive terminal; do not pipe a password.")
    password=getpass("Choose a new LOCAL DEMO password (at least 12 characters, not a real account password): ")
    if len(password)<12 or password!=getpass("Confirm local demo password: "):
        raise DataError("Passwords do not meet length/confirmation requirements.")
    hasher=PasswordHasher()
    return {username:hasher.hash(password) for username,_,_ in USERS}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle",default="/seed-data/catalog.json.gz")
    parser.add_argument("--manifest",default="/seed-data/manifest.json")
    parser.add_argument("--demo",action="store_true",help="Create fictional teams/users/inventory; prompt for a local-only password.")
    parser.add_argument("--verify-only",action="store_true",help="Validate the local bundle without a database or credentials.")
    args=parser.parse_args()
    try:
        snapshot,manifest=read_bundle(args.bundle,args.manifest)
        if args.verify_only:
            print(json.dumps({"status":"verified","kind":snapshot["kind"],"counts":manifest["counts"],
                              "bundle_sha256":manifest["bundle_sha256"]},indent=2))
            return
        from app import db
        from scripts import migrate
        hashes=prompt_hashes() if args.demo else None
        with db.connect() as conn:
            if migrate.pending_migrations(conn):
                raise DataError("Apply schema migrations first with python -m scripts.migrate.")
            result=load_snapshot(conn,snapshot,manifest,demo_hashes=hashes)
        print(json.dumps(result,indent=2))
    except (DataError,ValueError,KeyError,TypeError,OSError) as exc:
        parser.exit(1,f"Seed failed: {exc}\n")
    except Exception as exc:
        # Never print SQL details or account credentials.
        parser.exit(1,f"Seed failed: {type(exc).__name__} (SQLSTATE {getattr(exc,'sqlstate',None) or 'unavailable'}).\n")


if __name__=="__main__":
    main()
