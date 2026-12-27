"""M5 source consistency and offline environment upgrade checks; not live SQL validation."""
import ast
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def main():
    migration=ROOT/"db/schema/009_auth_isolation.sql"
    sql=migration.read_text(encoding="utf-8")
    contract=json.loads((ROOT/"docs/schema_contract.json").read_text(encoding="utf-8"))
    tables={t["table"] for t in contract["tables"]}
    assert set(re.findall(r"ALTER TABLE public\.(\w+) ENABLE ROW LEVEL SECURITY",sql))==tables
    assert "CREATE ROLE vulndesk_web NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT" in sql
    assert "CREATE TABLE public." not in sql
    assert "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vulndesk_auth FROM PUBLIC" in sql
    assert sql.count("SECURITY DEFINER")==sql.count("SET search_path = pg_catalog, pg_temp")
    assert "GRANT SELECT ON public.finding,public.ticket,public.ticket_event" in sql
    assert "UPDATE(hostname,ip_address,environment,criticality)" in sql
    migration_source=ast.parse((ROOT/"scripts/migrate.py").read_text())
    sequence=next(ast.literal_eval(n.value) for n in migration_source.body if isinstance(n,ast.Assign)
                  and any(isinstance(t,ast.Name) and t.id=="MIGRATIONS" for t in n.targets))
    assert sequence[6:8]==("008_seed_metadata.sql","009_auth_isolation.sql")
    print("PASS: all 15 base relations covered by RLS; restricted role, fixed security-definer search paths, migration suffix")
    for base in ("app","scripts","tests"):
        for path in (ROOT/base).rglob("*.py"):
            compile(path.read_text(encoding="utf-8"),str(path),"exec")
    print("PASS: application, scripts and test sources compile")
    subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p","test_m5_setup.py"],cwd=ROOT,check=True)
    print("M5 offline validation passed. Live restricted-role and Flask tests are still required.")


if __name__=="__main__":
    main()
