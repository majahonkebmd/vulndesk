"""Static M9 checks; actual plans, metrics and PostgreSQL tests are separate."""
import ast
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def main():
    for directory in ("app", "benchmarks", "scripts", "tests"):
        for path in (ROOT / directory).rglob("*.py"):
            compile(path.read_text(encoding="utf-8"),str(path),"exec")
    print("PASS: Python sources compile")
    sequence=next(ast.literal_eval(n.value) for n in ast.parse((ROOT/"scripts/migrate.py").read_text()).body
        if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="MIGRATIONS" for t in n.targets))
    assert sequence==("001_initial_schema.sql","002_users_and_roles.sql","003_vulnerability_data.sql",
                      "004_findings_and_assets.sql","005_indexes_and_constraints.sql","007_read_views.sql",
                      "008_seed_metadata.sql","009_auth_isolation.sql","010_remediation_workflow.sql",
                      "011_performance_indexes.sql")
    migration=(ROOT/"db/schema"/sequence[-1]).read_text(encoding="utf-8")
    statements=[s.strip() for s in re.sub(r"(?m)^--.*","",migration).split(";") if s.strip()]
    assert statements and all(s.startswith("CREATE INDEX m9_") for s in statements)
    print("PASS: append-only performance index migration; previous integrity migrations retained")
    runner=(ROOT/"benchmarks/run_benchmarks.py").read_text(encoding="utf-8")
    assert "VULNDESK_BENCHMARK" in runner and "check_empty(owner)" in runner
    assert "before==after" in runner and "sig0==sig1" in runner and "default=20" in runner
    assert "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)" in runner
    assert "benchmarks/" in (ROOT/"Dockerfile").read_text(encoding="utf-8")
    print("PASS: isolated benchmark guard, identical dataset/results and 20-repeat plan evidence")
    print("M9 offline validation passed; run the live benchmark and full PostgreSQL regression separately.")


if __name__=="__main__":
    main()
