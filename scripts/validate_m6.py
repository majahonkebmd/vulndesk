"""M6 offline source checks. Actual HTTP/SQL verification requires Docker."""
import ast
from pathlib import Path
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
    assert len(sequence)==8 and sequence[-1]=="009_auth_isolation.sql"
    assert len(list((ROOT/"db/schema").glob("*.sql")))==9 # includes earlier intentionally unused 006 file
    print("PASS: M6 reuses M5 migration sequence; no new schema migration",flush=True)
    for file in ("inventory_routes.py","catalog_routes.py"):
        source=(ROOT/"app/routes"/file).read_text()
        assert "require_roles" in source and "g.conn" in source
    assert "DELETE FROM public.asset WHERE asset_id=%s" in (ROOT/"app/repositories/inventory.py").read_text()
    names=("assets","asset_form","asset_detail","asset_delete","software_form","software_delete","catalog","cve_detail","pagination")
    assert all((ROOT/"app/templates"/(name+".html")).is_file() for name in names)
    print("PASS: route/repository boundaries and all nine M6 templates present",flush=True)
    subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p","test_m6_validation.py"],cwd=ROOT,check=True)
    print("M6 source and offline validation passed; run live PostgreSQL/Flask tests in Docker.")


if __name__=="__main__":
    main()
