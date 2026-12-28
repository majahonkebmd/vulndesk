"""Run repeatable M9 measurements in an empty dedicated PostgreSQL 16 benchmark DB."""
import argparse
import csv
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from http.cookiejar import CookieJar
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import statistics
from threading import Thread
from time import perf_counter_ns
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, ProxyHandler, Request

import psycopg
from argon2 import PasswordHasher
from werkzeug.serving import make_server, WSGIRequestHandler

from app import create_app, db
from app.repositories.reports import DASHBOARD_SQL
from db.seed.bundle import read_bundle
from db.seed.common import matches
from db.seed.generate_demo_data import candidates
from db.seed.load_data import load_snapshot
from scripts import migrate
from scripts.provision_web import provision

ROOT = Path(__file__).resolve().parent
BASELINE_PREFIX = 9
INDEX_NAMES = ("m9_affected_product_cve_idx",)
# Fixed names and primary-key ordering, never user-provided SQL.
TABLE_KEYS = {
    "vendor": "vendor_id", "product": "product_id", "vulnerability": "cve_id",
    "cwe": "cwe_id", "vulnerability_cwe": "cve_id,cwe_id", "kev_entry": "cve_id",
    "vuln_affected_product": "affected_id", "epss_score": "cve_id,score_date",
    "team": "team_id", "asset": "asset_id", "asset_software": "asset_id,product_id,version_text",
    "finding": "finding_id", "ticket": "ticket_id", "ticket_event": "event_id",
}


def canonical(value):
    return json.dumps(value, sort_keys=True, default=str, ensure_ascii=False, separators=(",", ":"))


def digest(value):
    return sha256(canonical(value).encode()).hexdigest()


def percentile95(values):
    """Nearest-rank empirical p95, including the maximum for samples below 20."""
    if not values:
        raise ValueError("Empty measurement sample")
    return sorted(values)[math.ceil(.95 * len(values)) - 1]


def check_empty(conn):
    if os.getenv("VULNDESK_BENCHMARK") != "1":
        raise RuntimeError("Set VULNDESK_BENCHMARK=1 only in the isolated benchmark profile.")
    with conn.transaction():
        name, role, version = conn.execute(
            "SELECT current_database(),current_user,current_setting('server_version_num')::int"
        ).fetchone()
        if (name, role) != ("vulndesk_benchmark", "vulndesk_benchmark") or not 160000 <= version < 170000:
            raise RuntimeError("Use an empty dedicated PostgreSQL 16 vulndesk_benchmark database and owner.")
        if conn.execute("""SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                            WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S'))""").fetchone()[0]:
            raise RuntimeError("Benchmark database is not empty; recreate benchmark-db only.")
        if conn.execute("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='vulndesk_web')").fetchone()[0]:
            raise RuntimeError("Use a fresh isolated PostgreSQL cluster, not a database on the development/test server.")


def seed(conn, public_dir=None):
    """Build one frozen workload; no writes to actual application data."""
    recipe = {"kind": "synthetic", "recipe_sha256": sha256((ROOT/"seed_synthetic.sql").read_bytes()).hexdigest(),
              "teams": 6, "assets_per_team": 10, "software_per_asset": 2}
    if public_dir:
        snapshot, manifest = read_bundle(public_dir/"catalog.json.gz", public_dir/"manifest.json")
        if snapshot["kind"] != "public":
            raise RuntimeError("Public mode needs the verified public M4 bundle.")
        load_snapshot(conn, snapshot, manifest)
        recipe.update(kind="public", bundle_sha256=manifest["bundle_sha256"])
    else:
        with conn.transaction():
            conn.execute((ROOT/"seed_synthetic.sql").read_text(encoding="utf-8"), prepare=False)

    password = secrets.token_urlsafe(24)
    token = secrets.token_hex(32)
    hashed = PasswordHasher().hash(password)
    with conn.transaction():
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        # Pick supported version candidates from actual bounds, one per product.
        rows = conn.execute("""SELECT product_id,ver_from,from_inclusive,ver_until,until_inclusive
                               FROM public.vuln_affected_product ORDER BY product_id,affected_id""").fetchall()
        versions = {}
        for product, lower, li, upper, ui in rows:
            if product in versions:
                continue
            bound = dict(ver_from=lower, from_inclusive=li, ver_until=upper, until_inclusive=ui)
            positive = next((v for v in candidates(bound) if matches(v, bound)), None)
            if positive is not None:
                versions[product] = positive
        if not versions:
            raise RuntimeError("No supported product versions in the chosen catalog.")
        conn.execute("CREATE TEMP TABLE bench_version(seq integer PRIMARY KEY,product_id integer,version_text text) ON COMMIT DROP")
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO bench_version VALUES (%s,%s,%s)",
                            [(i,p,v) for i,(p,v) in enumerate(versions.items(),1)])
        conn.execute("INSERT INTO public.team(name) SELECT 'Benchmark Team '||n FROM generate_series(1,6) n")
        conn.execute("""INSERT INTO public.app_user(username,password_hash,team_id,role,created_at)
                        SELECT 'benchmark_analyst_'||team_id,%s,team_id,'analyst','2026-01-01' FROM public.team""", (hashed,))
        team, user = conn.execute("SELECT team_id,user_id FROM public.app_user ORDER BY team_id LIMIT 1").fetchone()
        conn.execute("INSERT INTO vulndesk_auth.web_session(token_digest,user_id) VALUES (%s,%s)",
                     (sha256(token.encode()).hexdigest(),user))
        conn.execute("""INSERT INTO public.asset(team_id,hostname,environment,criticality,created_at)
                        SELECT team_id,'bench-'||team_id||'-'||n||'.example.test','dev',1+n%5,'2026-01-01'
                        FROM public.team CROSS JOIN generate_series(1,10) n ORDER BY team_id,n""")
        conn.execute("""INSERT INTO public.asset_software(asset_id,product_id,version_text,installed_at)
                        SELECT a.asset_id,v.product_id,
                          CASE WHEN slots.n=1 AND a.asset_id%9=0 THEN 'benchmark-unsupported' ELSE v.version_text END,
                          DATE '2026-01-01'
                        FROM public.asset a CROSS JOIN generate_series(0,1) slots(n)
                        JOIN bench_version v ON v.seq=1+((a.asset_id*17+slots.n*13)%(SELECT count(*) FROM bench_version))
                        ORDER BY a.asset_id,slots.n ON CONFLICT DO NOTHING""")
        # Deterministic current matches are calculated from supported stored records, not fabricated.
        conn.execute("""INSERT INTO public.finding(asset_id,cve_id,current_match,first_seen,last_seen,last_checked_at)
                        SELECT DISTINCT a.asset_id,ap.cve_id,true,TIMESTAMPTZ '2026-01-02 00:00:00+00',TIMESTAMPTZ '2026-01-02 00:00:00+00',TIMESTAMPTZ '2026-01-02 00:00:00+00'
                        FROM public.asset a JOIN public.asset_software s USING(asset_id)
                        JOIN public.vuln_affected_product ap USING(product_id)
                        WHERE public.version_matches(s.version_norm,ap.ver_from,ap.from_inclusive,ap.ver_until,ap.until_inclusive)
                        ORDER BY a.asset_id,ap.cve_id""")
        # Fictional open SLA fixtures only. Dates are relative to frozen run date.
        conn.execute("""INSERT INTO public.ticket(finding_id,created_by,priority,status,due_date,created_at)
                        SELECT f.finding_id,u.user_id,1+(f.finding_id%4),'open',
                        (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date+(CASE WHEN f.finding_id%2=0 THEN -7 ELSE 7 END),
                        CURRENT_TIMESTAMP-interval '30 days'
                        FROM public.finding f JOIN public.asset a USING(asset_id)
                        JOIN public.app_user u USING(team_id)
                        WHERE f.finding_id%5=0 ORDER BY f.finding_id""")
        conn.execute("""INSERT INTO public.ticket_event(ticket_id,actor_id,event_type,new_status,created_at)
                        SELECT ticket_id,created_by,'created','open',created_at FROM public.ticket ORDER BY ticket_id""")
        search_text = conn.execute("SELECT cve_id FROM public.vulnerability ORDER BY cve_id LIMIT 1").fetchone()
        if search_text is None:
            raise RuntimeError("No CVE search input in selected catalog.")
    recipe["supported_products"] = len(versions)
    return recipe, team, search_text[0], token, password


def fingerprint(conn):
    """Hash all measured catalog/operation rows, excluding credential/session metadata."""
    result = {}
    with conn.transaction():
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        for table, key in TABLE_KEYS.items():
            # Hash each row then concatenate in primary-key order; table/key are constants.
            count, checksum = conn.execute(f"""SELECT count(*),md5(COALESCE(string_agg(md5(t::text),''
                                       ORDER BY {key}),'')) FROM public.{table} t""").fetchone()
            result[table] = {"rows": count, "ordered_row_md5": checksum}
    return result


def indexes(conn):
    with conn.transaction():
        return {name: {"bytes": size, "unique": unique, "definition": definition}
                for name,size,unique,definition in conn.execute("""
            SELECT idx.relname,pg_relation_size(idx.oid),i.indisunique,pg_get_indexdef(idx.oid)
            FROM pg_index i JOIN pg_class idx ON i.indexrelid=idx.oid
            JOIN pg_namespace n ON idx.relnamespace=n.oid WHERE n.nspname='public'
            ORDER BY idx.relname""")}


def analyze(conn):
    conn.autocommit = True
    try:
        conn.execute("VACUUM (ANALYZE)")
    finally:
        conn.autocommit = False


def queries(team, search_text):
    sqls = re.findall(r"(?ms)^SELECT .*?;(?=\n|$)", (ROOT/"queries.sql").read_text(encoding="utf-8"))
    assert len(sqls) == 3
    return {
        "Q1_catalog": (sqls[0].rstrip(";"), (search_text,search_text), "web"),
        "Q2_match": (sqls[1].rstrip(";"), (team,), "owner"),
        "Q3_risk": (sqls[2].rstrip(";"), (team,), "web"),
        "Q4_dashboard": (DASHBOARD_SQL.rstrip().rstrip(";"), (team,), "web"),
    }


def get_index_names(node):
    selected = [node["Index Name"]] if "Index Name" in node else []
    return selected + [n for p in node.get("Plans",[]) for n in get_index_names(p)]


def sql_measure(conn, sql, params):
    start = perf_counter_ns()
    rows = conn.execute(sql,params,prepare=False).fetchall()
    elapsed = (perf_counter_ns()-start)/1e6
    return elapsed, len(rows), digest(rows)


class Quiet(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


@contextmanager
def http_client(team, search_text, password):
    """Actual localhost HTTP via Flask/Werkzeug and real restricted PostgreSQL sessions."""
    old = {k:os.environ.get(k) for k in ("DB_USER","DB_PASSWORD","VULNDESK_SECURE_COOKIE")}
    os.environ.update(DB_USER="vulndesk_web", DB_PASSWORD=os.environ["VULNDESK_WEB_DB_PASSWORD"], VULNDESK_SECURE_COOKIE="0")
    server = None
    try:
        app = create_app({"TESTING":False,"SECRET_KEY":secrets.token_hex(32)})
        server = make_server("127.0.0.1",0,app,request_handler=Quiet)
        Thread(target=server.serve_forever,daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        with opener.open(base+"/login",timeout=90) as response:
            form = response.read().decode()
        csrf = re.search(r'name="csrf_token" value="([^"]+)"',form).group(1)
        fields = urlencode(dict(username=f"benchmark_analyst_{team}",password=password,csrf_token=csrf)).encode()
        with opener.open(Request(base+"/login",data=fields),timeout=90) as response:
            assert response.status == 200 and urlsplit(response.url).path == "/dashboard/"
            assert b'data-metric="current_matches"' in response.read()
        endpoints = {"HTTP_catalog":"/catalog/?"+urlencode({"q":search_text}),
                     "HTTP_dashboard":"/dashboard/"}
        def fetch(name):
            path = endpoints[name]
            start = perf_counter_ns()
            with opener.open(base+path,timeout=90) as response:
                body = response.read()
                elapsed = (perf_counter_ns()-start)/1e6
                assert response.status == 200 and urlsplit(response.url).path == urlsplit(path).path
                assert b"VulnDesk" in body and (name!="HTTP_dashboard" or b'data-metric="current_matches"' in body)
            return elapsed, len(body)
        yield endpoints, fetch
    finally:
        if server:
            server.shutdown()
            server.server_close()
        for key,value in old.items():
            if value is None: os.environ.pop(key,None)
            else: os.environ[key]=value


def measure_condition(owner, token, password, team, search_text, condition, out, repeats, warmups):
    measures, signatures, plans = [], {}, {}
    web_config = dict(host=os.environ["DB_HOST"],port=os.getenv("DB_PORT","5432"),
                      dbname="vulndesk_benchmark",user="vulndesk_web",
                      password=os.environ["VULNDESK_WEB_DB_PASSWORD"],connect_timeout=5)
    with psycopg.connect(**web_config) as web, owner.transaction():
        owner.execute("SET TRANSACTION READ ONLY")
        web.execute("SET TRANSACTION READ ONLY")
        web.execute("SELECT set_config('vulndesk.session_digest',%s,true)", (sha256(token.encode()).hexdigest(),))
        assert web.execute("SELECT role,team_id FROM vulndesk_auth.actor()").fetchone()==("analyst",team)
        for c in (web,owner):
            c.execute("SET LOCAL TIME ZONE 'UTC'")
            c.execute("SET LOCAL statement_timeout='90s'")
        for name,(sql,params,role) in queries(team,search_text).items():
            conn = web if role=="web" else owner
            for _ in range(warmups):
                sql_measure(conn,sql,params)
            signature = None
            for iteration in range(1,repeats+1):
                ms,rows,checksum = sql_measure(conn,sql,params)
                if signature is None: signature = (rows,checksum)
                assert signature==(rows,checksum), f"Unstable result for {name}"
                measures.append(dict(condition=condition,query=name,repeat=iteration,ms=round(ms,6),rows=rows,result_sha256=checksum))
            signatures[name]=signature
            plan = conn.execute("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql,params,prepare=False).fetchone()[0]
            (out/"plans"/f"{condition}_{name}.json").write_text(json.dumps(plan,indent=2),encoding="utf-8")
            root = plan[0]["Plan"]
            plans[name] = dict(execution_ms=plan[0]["Execution Time"],planning_ms=plan[0]["Planning Time"],
                               shared_hit_blocks=root.get("Shared Hit Blocks",0),shared_read_blocks=root.get("Shared Read Blocks",0),
                               indexes=sorted(set(get_index_names(root))))
            print(f"{condition} {name}: {signature[0]} rows; median {statistics.median(m['ms'] for m in measures if m['query']==name):.2f} ms",flush=True)
    with http_client(team,search_text,password) as (endpoints,fetch):
        for name in endpoints:
            for _ in range(warmups): fetch(name)
            for iteration in range(1,repeats+1):
                ms,size=fetch(name)
                measures.append(dict(condition=condition,query=name,repeat=iteration,ms=round(ms,6),rows="",result_sha256=""))
            print(f"{condition} {name}: median {statistics.median(m['ms'] for m in measures if m['query']==name):.2f} ms",flush=True)
    return measures,signatures,plans


def write_csv(path, rows):
    with path.open("w",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def summarize(raw):
    groups = {}
    for row in raw:
        groups.setdefault((row["query"],row["condition"]),[]).append(row["ms"])
    summary=[]
    for query in dict.fromkeys(row["query"] for row in raw):
        base=groups[(query,"baseline")]
        indexed=groups[(query,"indexed")]
        b,i=statistics.median(base),statistics.median(indexed)
        summary.append(dict(query=query,repeats=len(base),baseline_median_ms=round(b,3),indexed_median_ms=round(i,3),
                            baseline_p95_ms=round(percentile95(base),3),indexed_p95_ms=round(percentile95(indexed),3),
                            median_improvement_pct=round(100*(b-i)/b,3),speedup=round(b/i,3)))
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT/"local-results")
    parser.add_argument("--public-dir",type=Path,help="Optional verified public M4 bundle directory; default synthetic.")
    parser.add_argument("--repeats",type=int,default=20)
    parser.add_argument("--warmups",type=int,default=3)
    args=parser.parse_args()
    if not 1<=args.repeats<=100 or not 1<=args.warmups<=20:
        parser.error("Use 1–100 repetitions and 1–20 warmups; final evidence uses 20/3.")
    # Validate before any writes. Do not reset, truncate or drop anything.
    if os.getenv("DB_NAME")!="vulndesk_benchmark" or os.getenv("VULNDESK_BENCHMARK")!="1":
        parser.error("Run only against the dedicated benchmark profile.")
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    out=args.out/stamp
    with db.connect() as owner:
        check_empty(owner)
        out.mkdir(parents=True,exist_ok=False)
        (out/"plans").mkdir()
        applied=migrate.apply_migrations(owner,benchmark_baseline=True)
        assert len(applied)==BASELINE_PREFIX
        provision(owner,os.environ["VULNDESK_WEB_DB_PASSWORD"])
        recipe,team,search_text,token,password=seed(owner,args.public_dir)
        analyze(owner)
        before=fingerprint(owner)
        print(f"Dataset {recipe['kind']}: "+", ".join(f"{name}={v['rows']}" for name,v in before.items()),flush=True)
        baseline_indexes=indexes(owner)
        assert not set(INDEX_NAMES)&baseline_indexes.keys()
        with owner.transaction():
            settings=dict(owner.execute("""SELECT name,setting FROM pg_settings WHERE name IN
                       ('server_version','shared_buffers','work_mem','effective_cache_size','max_parallel_workers_per_gather','random_page_cost','jit')""").fetchall())
        base,sig0,p0=measure_condition(owner,token,password,team,search_text,"baseline",out,args.repeats,args.warmups)
        write_csv(out/"baseline.csv",base)
        applied=migrate.apply_migrations(owner)
        assert applied==["011_performance_indexes.sql"]
        analyze(owner)
        after_indexes=indexes(owner)
        assert set(after_indexes)-set(baseline_indexes)==set(INDEX_NAMES)
        assert all(after_indexes[n]["definition"]==v["definition"] for n,v in baseline_indexes.items())
        indexed,sig1,p1=measure_condition(owner,token,password,team,search_text,"indexed",out,args.repeats,args.warmups)
        write_csv(out/"indexed.csv",indexed)
        after=fingerprint(owner)
        assert before==after, "Benchmark data changed across conditions."
        assert sig0==sig1, "Query results changed across conditions."
        summary=summarize(base+indexed)
        write_csv(out/"summary.csv",summary)
        evidence=dict(status="passed",date_utc=stamp,recipe=recipe,data_fingerprint=before,data_sha256=digest(before),
                      inputs=dict(team_id=team,search_text=search_text,repeats=args.repeats,warmups=args.warmups),
                      source_sha256={name:sha256(path.read_bytes()).hexdigest() for name,path in {
                          "runner":ROOT/"run_benchmarks.py","queries":ROOT/"queries.sql",
                          "seed_synthetic":ROOT/"seed_synthetic.sql","dashboard":ROOT.parent/"db/queries/dashboard.sql",
                          "index_migration":ROOT.parent/"db/schema/011_performance_indexes.sql"}.items()},
                      environment=dict(python=platform.python_version(),platform=platform.platform(),
                                       processor=platform.machine(),cpu_count=os.cpu_count(),postgresql=settings),
                      query_signatures={k:{"rows":v[0],"sha256":v[1]} for k,v in sig0.items()},
                      baseline_indexes=baseline_indexes,indexed_indexes=after_indexes,
                      plans={"baseline":p0,"indexed":p1},migrations_unchanged=True,result_equivalence=True,
                      comparisons=summary)
        (out/"evidence.json").write_text(json.dumps(evidence,indent=2),encoding="utf-8")
        print("PASS: integrity indexes retained, identical measured data and SQL query results.")
        print("Written:",out)


if __name__ == "__main__":
    main()
