"""Read-only deployment fingerprint for before/after a controlled restart.

Run with the owner migration service. Never writes a row, password or session.
Exclude auth activity (last login, failed attempts, tokens) from persistence
comparison so a fresh sign-in after restart does not invalidate the evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path

from app import db
from scripts import migrate

KEYS = {
    "vendor": "vendor_id", "product": "product_id", "vulnerability": "cve_id",
    "cwe": "cwe_id", "vulnerability_cwe": "cve_id,cwe_id", "kev_entry": "cve_id",
    "vuln_affected_product": "affected_id", "epss_score": "cve_id,score_date",
    "team": "team_id", "asset": "asset_id", "asset_software": "asset_id,product_id,version_text",
    "finding": "finding_id", "ticket": "ticket_id", "ticket_event": "event_id",
}


def capture(conn, hostname, *, allow_test=False):
    if migrate.pending_migrations(conn):
        raise ValueError("Apply all migrations before capturing evidence.")
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        database, role, version = conn.execute(
            "SELECT current_database(),current_user,current_setting('server_version_num')::int"
        ).fetchone()
        if database != role or database not in ({"vulndesk_dev","vulndesk_test"} if allow_test else {"vulndesk_dev"}):
            raise ValueError("Use the dedicated owner connection; test DB is explicit opt-in.")
        if not 160000 <= version < 170000:
            raise ValueError("Expected PostgreSQL 16.")
        seed=conn.execute("SELECT kind,bundle_sha256,demo_loaded FROM vulndesk_meta.seed_import").fetchone()
        if seed is None or not seed[2] or (seed[0]!="public" and not allow_test):
            raise ValueError("Expected verified seed and demo state before the restart check.")
        probe=conn.execute("SELECT asset_id,team_id FROM public.asset WHERE hostname=%s",(hostname,)).fetchall()
        if len(probe)!=1:
            raise ValueError("Probe hostname must identify exactly one existing fictional asset.")
        tables={}
        for table,key in KEYS.items():
            count,value=conn.execute(f"SELECT count(*),md5(coalesce(string_agg(md5(t::text),'' ORDER BY {key}),'')) FROM public.{table} t").fetchone()
            tables[table]={"count":count,"ordered_digest":value}
        count,value=conn.execute("""SELECT count(*),md5(coalesce(string_agg(
             md5(ROW(user_id,username,team_id,role,is_active,created_at)::text),'' ORDER BY user_id),'')) FROM public.app_user""").fetchone()
        tables["app_user_public_state"]={"count":count,"ordered_digest":value}
        result={"database":database,"server_version_num":version,"seed_kind":seed[0],
                "bundle_sha256":seed[1],"demo_loaded":seed[2],"probe_hostname":hostname,
                "probe_identity":list(probe[0]),"tables":tables,
                "migration_count":len(migrate.MIGRATIONS)}
        result["state_sha256"]=hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest()
        return result


def compare(before,after):
    # A restart may legitimately update PostgreSQL patch version; it must not change data.
    ignore={"server_version_num","state_sha256"}
    return {k:v for k,v in before.items() if k not in ignore}=={k:v for k,v in after.items() if k not in ignore}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-hostname",required=True)
    parser.add_argument("--output",type=Path,help="Optional capture file; stdout always contains JSON.")
    parser.add_argument("--verify",type=Path,help="Compare an earlier capture against current state.")
    args=parser.parse_args()
    with db.connect() as conn:
        current=capture(conn,args.probe_hostname)
    if args.verify:
        before=json.loads(args.verify.read_text(encoding="utf-8-sig"))
        if not compare(before,current):
            parser.exit(1,"Persistence check failed: measured state changed. Do not reset data.\n")
        current={"status":"PASS","before_sha256":before["state_sha256"],"after_sha256":current["state_sha256"],"capture":current}
    payload=json.dumps(current,indent=2)+"\n"
    if args.output:
        with args.output.open("x",encoding="utf-8") as stream:
            stream.write(payload)
    print(payload,end="")


if __name__=="__main__":
    main()
