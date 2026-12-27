"""Offline M3 source consistency checks; not a SQL parser or runtime validation."""
import ast
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def main():
    contract = json.loads((ROOT / "docs/schema_contract.json").read_text(encoding="utf-8"))
    tree = ast.parse((ROOT / "scripts/migrate.py").read_text(encoding="utf-8"))
    sequence = next(ast.literal_eval(node.value) for node in tree.body
                    if isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "MIGRATIONS" for t in node.targets))
    assert len(sequence) >= 6 and len(sequence) == len(set(sequence)) and tuple(sorted(sequence)) == sequence
    sequence = sequence[:6]  # M3 core prefix; later migrations append without changing applied SQL
    sql = "\n".join((ROOT / "db/schema" / name).read_text(encoding="utf-8") for name in sequence)
    assert not re.search(r"(?im)^\s*(DROP|TRUNCATE|DELETE)\b", sql)
    tables = dict(re.findall(r"CREATE TABLE public\.(\w+) \(\n(.*?)^\);", sql, re.M | re.S))
    assert set(tables) == {t["table"] for t in contract["tables"]}
    seen_fk = 0
    seen_unique = 0
    for t in contract["tables"]:
        name = t["table"]
        body = tables[name]
        for c in t["columns"]:
            line = next(line.strip() for line in body.splitlines()
                        if line.strip().startswith(c["name"] + " "))
            assert line.startswith(c["name"] + " " + c["type"]), (name, c["name"])
            assert ("NOT NULL" not in line) == c["nullable"], (name,c["name"])
            if c.get("generated"):
                assert c["generated"].replace("parse_version(","public.parse_version(") in line
            if "default" in c:
                assert "DEFAULT " + c["default"] in line
        assert len(re.findall(r"^    \w+ (?:integer|bigint|smallint|text|numeric|timestamptz|date|boolean|inet)",body,re.M)) == len(t["columns"])
        assert "PRIMARY KEY (" + ", ".join(t["primary_key"]) + ")" in body
        for f in t["foreign_keys"]:
            expected = f"FOREIGN KEY ({', '.join(f['columns'])}) REFERENCES public.{f['references']} ({', '.join(f['referenced_columns'])}) ON UPDATE {f['on_update']} ON DELETE {f['on_delete']}"
            assert expected in body, expected
            seen_fk += 1
        for rule in t["checks"]:
            assert "CONSTRAINT " + rule["name"] + " CHECK" in body, rule["name"]
        for r in t["unique_rules"]:
            assert re.search(r"\b" + r["name"] + r"\b", sql), r["name"]
            seen_unique += 1
    assert seen_fk == 20 == sql.count("FOREIGN KEY (")
    assert seen_unique == 9
    assert sql.count("CREATE UNIQUE INDEX ") + sql.count("UNIQUE NULLS NOT DISTINCT") == 9
    assert sql.index("CREATE FUNCTION public.parse_version") < sql.index("CREATE TABLE public.asset_software")
    assert sql.index("CREATE TABLE public.epss_score") < sql.index("CREATE VIEW public.latest_epss")
    print("PASS: six explicit SQL migrations, 15 base tables, 20 FKs, 9 uniqueness rules; contract source consistency")
    print("PASS: generated version function precedes table; constraints and read views present; no DROP/TRUNCATE/DELETE statements")
    tests = ast.parse((ROOT / "tests/test_db.py").read_text(encoding="utf-8"))
    cases = sum(1 for n in tests.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_"))
    assert cases >= 15
    for p in ("scripts/migrate.py","scripts/validate_m3.py","tests/test_db.py"):
        compile((ROOT/p).read_text(encoding="utf-8"),p,"exec")
    print(f"PASS: Python source compiles; {cases} M3 PostgreSQL test functions present (including parameterized cases)")
    print("M3 source validation passed. Live PostgreSQL tests still required.")


if __name__ == "__main__":
    main()
