"""Offline static consistency checks for M1 documentation; not runtime SQL tests."""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
expected = {
    "VENDOR": {"vendor_id"}, "PRODUCT": {"product_id"},
    "VULNERABILITY": {"cve_id"}, "CWE": {"cwe_id"}, "KEV_ENTRY": {"cve_id"},
    "VULNERABILITY_CWE": {"cve_id", "cwe_id"},
    "VULN_AFFECTED_PRODUCT": {"affected_id"},
    "EPSS_SCORE": {"cve_id", "score_date"}, "TEAM": {"team_id"},
    "APP_USER": {"user_id"}, "ASSET": {"asset_id"},
    "ASSET_SOFTWARE": {"asset_id", "product_id", "version_text"},
    "FINDING": {"finding_id"}, "TICKET": {"ticket_id"},
    "TICKET_EVENT": {"event_id"},
}
diagram = (DOCS / "er_diagram.mermaid").read_text(encoding="utf-8")
dictionary = (DOCS / "data_dictionary.md").read_text(encoding="utf-8")
concept = (DOCS / "02_conceptual_design.md").read_text(encoding="utf-8")
req = (DOCS / "01_requirements.md").read_text(encoding="utf-8")
tests = (ROOT / "tests/test_cases.md").read_text(encoding="utf-8")
decisions = (DOCS / "decisions.md").read_text(encoding="utf-8")

entities = dict(re.findall(r"^\s+([A-Z_]+)\s*\{\n(.*?)^\s+\}", diagram, re.M | re.S))
assert set(entities) == set(expected), "Expected exactly 15 named entities"
for name, body in entities.items():
    attrs = re.findall(r"^\s*\w+\s+(\w+)(.*)$", body, re.M)
    actual_pk = {field for field, flags in attrs if re.search(r"\bPK\b", flags)}
    assert actual_pk == expected[name], (name, actual_pk)
    row = next(line for line in dictionary.splitlines() if line.startswith(f"| {name.lower()} |"))
    for field, _ in attrs:
        assert re.search(rf"\b{field}\b", row), (name, field)
print("PASS: 15 entities, primary identifiers and diagram attributes covered in dictionary")

edges = re.findall(r"^\s+([A-Z_]+)\s+([|o}{.\-]+)\s+([A-Z_]+)\s*:", diagram, re.M)
assert len(edges) == 20
assert all(a in expected and b in expected for a, _, b in edges)
assert ("TEAM", "|o..o{", "APP_USER") in edges
assert ("TICKET", "||..|{", "TICKET_EVENT") in edges
identifying = {("VULNERABILITY", "KEV_ENTRY"), ("VULNERABILITY", "VULNERABILITY_CWE"),
               ("CWE", "VULNERABILITY_CWE"), ("VULNERABILITY", "EPSS_SCORE"),
               ("ASSET", "ASSET_SOFTWARE"), ("PRODUCT", "ASSET_SOFTWARE")}
assert {(a, b) for a, rel, b in edges if "--" in rel} == identifying
table_edges = [line for line in concept.splitlines() if re.match(r"\| [a-z_]+ \| [a-z_]+(?: / [a-z_]+)? \| (?:0\.\.1|1) \|", line)]
assert len(table_edges) == len(edges)
print("PASS: 20 relationship roles; identifying and optional-participation checks")

fr = {f"FR-{i:02d}" for i in range(1, 15)}
nfr = {f"NFR-{i:02d}" for i in range(1, 7)}
for prefix, expected_ids in [("FR", fr), ("NFR", nfr)]:
    for document in (req, tests):
        found = set(re.findall(rf"^\| ({prefix}-\d{{2}}) \|", document, re.M))
        assert found == expected_ids, (prefix, found)
assert set(re.findall(r"^\| (D\d{2}) \|", decisions, re.M)) == {f"D{i:02d}" for i in range(1, 11)}
print("PASS: 14 functional and 6 non-functional requirements traced; 10 decisions")
assert (DOCS / "er_diagram/overview.svg").is_file()
print("PASS: rendered ER overview present")
print("M1 static validation passed (runtime schema, constraints, and workflows not yet implemented).")
