"""Offline M4 regression checks; real downloads and PostgreSQL tests are separate."""
import ast
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def main():
    source=ast.parse((ROOT/"scripts/migrate.py").read_text(encoding="utf-8"))
    names=next(ast.literal_eval(n.value) for n in source.body if isinstance(n,ast.Assign)
               and any(isinstance(t,ast.Name) and t.id=="MIGRATIONS" for t in n.targets))
    assert names[:7]==("001_initial_schema.sql","002_users_and_roles.sql","003_vulnerability_data.sql",
                   "004_findings_and_assets.sql","005_indexes_and_constraints.sql","007_read_views.sql",
                   "008_seed_metadata.sql")
    for p in sorted((ROOT/"db/seed").glob("*.py")):
        compile(p.read_text(encoding="utf-8"),str(p),"exec")
    print("PASS: original six migrations retained; seed ledger appended as 008; seed Python source compiles",flush=True)
    subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p","test_seed_preparation.py"],
                   cwd=ROOT,check=True)
    print("M4 offline validation passed; live source download and PostgreSQL ingestion still require verification.")


if __name__=="__main__":
    main()
