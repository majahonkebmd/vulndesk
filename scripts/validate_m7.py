"""M7 offline source/validation checks; PostgreSQL execution requires Docker."""
import ast
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def main():
    for base in ("app","scripts","tests"):
        for path in (ROOT/base).rglob("*.py"):
            compile(path.read_text(encoding="utf-8"),str(path),"exec")
    print("PASS: Python source compiles",flush=True)
    sequence=next(ast.literal_eval(n.value) for n in ast.parse((ROOT/"scripts/migrate.py").read_text()).body
        if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="MIGRATIONS" for t in n.targets))
    assert sequence[:9]==("001_initial_schema.sql","002_users_and_roles.sql","003_vulnerability_data.sql",
        "004_findings_and_assets.sql","005_indexes_and_constraints.sql","007_read_views.sql",
        "008_seed_metadata.sql","009_auth_isolation.sql","010_remediation_workflow.sql")
    sql=(ROOT/"db/schema"/sequence[8]).read_text()
    assert "CREATE TABLE " not in sql and "DROP " not in sql
    assert "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vulndesk_workflow FROM PUBLIC" in sql
    grant=sql.split("GRANT EXECUTE ON FUNCTION",1)[1].split("TO vulndesk_web",1)[0]
    assert set(re.findall(r"vulndesk_workflow\.(\w+)\(",grant))=={
        "refresh_team","create_ticket","move_ticket","ticket_people","eligible_analysts"}
    assert "CREATE VIEW public.finding_risk WITH (security_invoker=true)" in sql
    assert "pg_advisory_xact_lock(1447316789::bigint)" in sql
    assert "ON CONFLICT (asset_id,cve_id)" in sql
    assert "public.version_matches" in sql
    assert "GRANT SELECT ON public.finding_risk TO vulndesk_web" in sql
    assert not re.search(r"GRANT\s+(?:INSERT|UPDATE|DELETE|ALL)\s+ON\s+public\.(?:finding|ticket|ticket_event)",sql)
    assert sql.count("SECURITY DEFINER")==sql.count("SECURITY DEFINER SET search_path = pg_catalog, pg_temp")
    print("PASS: append-only migration suffix, bounded workflow grants, match upsert, shared lock and invoker risk view",flush=True)
    assert all((ROOT/"app/templates"/(name+".html")).is_file() for name in ("findings","finding_detail","tickets","ticket_detail"))
    assert "NULLS LAST" in (ROOT/"app/repositories/workflow.py").read_text()
    print("PASS: risk order, four workflow pages and route/repository sources present",flush=True)
    subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p","test_m7_validation.py"],cwd=ROOT,check=True)
    print("M7 offline validation passed; live PostgreSQL concurrency/HTTP tests still required.")


if __name__=="__main__":
    main()
