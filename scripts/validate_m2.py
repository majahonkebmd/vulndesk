"""Validate the M2 design contract with Python's standard library (no DB needed)."""
from itertools import combinations
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def subsets(attributes):
    items = sorted(attributes)
    return [frozenset(s) for n in range(len(items) + 1)
            for s in combinations(items, n)]


def closure(determinant, fds):
    result = set(determinant)
    while True:
        previous = result.copy()
        for left, right in fds:
            if left <= result:
                result.update(right)
        if previous == result:
            return frozenset(result)


def analyze(attributes, keys, additional=()):
    attributes = frozenset(attributes)
    fds = [(frozenset(k), attributes) for k in keys]
    fds += [(frozenset(f["determinant"]), frozenset(f["dependent"]))
            for f in additional]
    all_closures = {s: closure(s, fds) for s in subsets(attributes)}
    candidate = []
    for s, closed in all_closures.items():
        if closed == attributes and not any(k <= s for k in candidate):
            candidate.append(s)
    prime = frozenset().union(*candidate)
    nonprime = attributes - prime
    second = not any(s < k and (closed - s) & nonprime
                     for k in candidate for s, closed in all_closures.items())
    third = not any(closed != attributes and (closed - s) & nonprime
                    for s, closed in all_closures.items())
    bcnf = not any(closed != attributes and closed - s
                   for s, closed in all_closures.items())
    return set(candidate), (second, third, bcnf)


def validate_structure(data):
    tables = {t["table"]: t for t in data["tables"]}
    require(len(tables) == len(data["tables"]) == data["conceptual_entity_count"] == 15,
            "Expected exactly 15 distinct relations")
    diagram = (DOCS / "er_diagram.mermaid").read_text(encoding="utf-8")
    conceptual = {}
    for entity, body in re.findall(r"^\s*([A-Z_]+)\s*\{\s*\n(.*?)^\s*\}", diagram,
                                   flags=re.M | re.S):
        conceptual[entity.lower()] = {
            line.split()[1]: "PK" in line.split()[2:]
            or "PK," in line.split()[2:]
            for line in body.strip().splitlines()
        }
    require(set(conceptual) == set(tables), "ER/table name mismatch")
    columns = {name: {c["name"]: c for c in t["columns"]} for name, t in tables.items()}
    actual_roles = set()
    for name, table in tables.items():
        cols = columns[name]
        require(len(cols) == len(table["columns"]), f"{name}: duplicate column")
        require(set(cols) - set(table["physical_derived_attributes"]) == set(conceptual[name]),
                f"{name}: ER attributes differ from logical contract")
        pk = set(table["primary_key"])
        require(pk == {c for c, marked in conceptual[name].items() if marked},
                f"{name}: primary identifier mismatch")
        require(table["primary_key"] in table["candidate_keys"],
                f"{name}: PK not a candidate key")
        for key in table["candidate_keys"]:
            require(key and len(key) == len(set(key))
                    and all(c in cols and not cols[c]["nullable"] for c in key),
                    f"{name}: invalid or nullable candidate key")
        for fk in table["foreign_keys"]:
            parent = fk["references"]
            actual_roles.add((name, tuple(fk["columns"]), parent))
            require(parent in tables and fk["referenced_columns"] == tables[parent]["primary_key"],
                    f"{name}: invalid FK target")
            require(len(fk["columns"]) == len(fk["referenced_columns"]),
                    f"{name}: FK arity")
            require(all(cols[a]["type"] == columns[parent][b]["type"]
                        for a, b in zip(fk["columns"], fk["referenced_columns"])),
                    f"{name}: FK type mismatch")
            require(fk["on_update"] == "RESTRICT", f"{name}: mutable identifier")
            allowed_cascade = {( "kev_entry", "vulnerability"),
                               ("vulnerability_cwe", "vulnerability"),
                               ("vuln_affected_product", "vulnerability"),
                               ("epss_score", "vulnerability"),
                               ("asset_software", "asset"), ("finding", "asset")}
            require(fk["on_delete"] == ("CASCADE" if (name, parent) in allowed_cascade
                                       else "RESTRICT"), f"{name}: retention rule mismatch")
    roles = {
        ("product", ("vendor_id",), "vendor"),
        ("vuln_affected_product", ("product_id",), "product"),
        ("vuln_affected_product", ("cve_id",), "vulnerability"),
        ("kev_entry", ("cve_id",), "vulnerability"),
        ("vulnerability_cwe", ("cve_id",), "vulnerability"),
        ("vulnerability_cwe", ("cwe_id",), "cwe"),
        ("epss_score", ("cve_id",), "vulnerability"),
        ("app_user", ("team_id",), "team"),
        ("asset", ("team_id",), "team"),
        ("asset_software", ("asset_id",), "asset"),
        ("asset_software", ("product_id",), "product"),
        ("finding", ("asset_id",), "asset"),
        ("finding", ("cve_id",), "vulnerability"),
        ("ticket", ("finding_id",), "finding"),
        ("ticket", ("created_by",), "app_user"),
        ("ticket", ("assignee_id",), "app_user"),
        ("ticket_event", ("ticket_id",), "ticket"),
        ("ticket_event", ("actor_id",), "app_user"),
        ("ticket_event", ("old_assignee_id",), "app_user"),
        ("ticket_event", ("new_assignee_id",), "app_user"),
    }
    require(actual_roles == roles and sum(len(t["foreign_keys"]) for t in tables.values()) == 20,
            "Missing, extra or duplicated relationship role")
    optional = {("app_user", "team_id"), ("ticket", "assignee_id"),
                ("ticket_event", "actor_id"), ("ticket_event", "old_assignee_id"),
                ("ticket_event", "new_assignee_id")}
    require({(t, c) for t, keys, _ in roles for c in keys if columns[t][c]["nullable"]}
            == optional, "Optional FK mismatch")
    uniqueness = {r["name"]: r["kind"] for t in tables.values() for r in t["unique_rules"]}
    require(uniqueness == {
        "vendor_name_ci": "unique", "product_vendor_name_ci": "unique",
        "affected_range_identity": "unique_nulls_not_distinct", "team_name_ci": "unique",
        "app_user_username_ci": "unique", "app_user_email_ci": "unique_nonnull",
        "asset_team_hostname_ci": "unique", "finding_asset_cve": "unique",
        "one_active_ticket_per_finding": "partial_unique",
    }, "Uniqueness rules differ from M2 design")
    print("PASS: 15 relations match conceptual entities, logical attributes and primary identifiers")
    print("PASS: 20 foreign-key roles, types, optionality and retention rules; 9 unique rules")
    return tables, columns


def validate_fds(tables, columns):
    for name, t in tables.items():
        physical = frozenset(columns[name])
        logical = physical - set(t["physical_derived_attributes"])
        keys = t["candidate_keys"]
        expected_keys = {frozenset(k) for k in keys}
        logical_keys, logical_nf = analyze(logical, keys)
        physical_keys, physical_nf = analyze(physical, keys, t["additional_fds"])
        require(logical_keys == physical_keys == expected_keys, f"{name}: candidate-key closure")
        require(logical_nf == (True, True, True), f"{name}: logical NF unexpectedly fails")
        expected = (False, False, False) if name == "asset_software" else (True, True, True)
        require(physical_nf == expected, f"{name}: physical NF mismatch")
    print("PASS: 15 logical relations satisfy 2NF/3NF/BCNF under declared global FDs")
    print("PASS: physical asset_software partial dependency identified (not 2NF/3NF/BCNF)")
    for name in ("vulnerability", "ticket"):
        t = tables[name]
        _, nf = analyze(columns[name], t["candidate_keys"], t["conditional_fds"])
        require(nf == (True, False, False), f"{name}: expected conditional dependency")
    user = tables["app_user"]
    user_keys, user_nf = analyze(columns["app_user"], user["candidate_keys"],
                                 user["conditional_fds"])
    require(frozenset({"email"}) in user_keys and user_nf == (True, True, True),
            "Supplied-email subset should have alternate identifier")
    print("PASS: conditional CVSS/score and fixed-SLA dependencies; present-email alternate key")


def normalize_version(value):
    """Reference model only; M3 must test the actual PostgreSQL parser."""
    if not re.fullmatch(r"[0-9]{1,15}(?:\.[0-9]{1,15}){0,7}", value):
        return None
    vector = [int(part) for part in value.split(".")]
    while len(vector) > 1 and vector[-1] == 0:
        vector.pop()
    return tuple(vector)


def valid_range(lower, lower_inc, upper, upper_inc, approved_all=False):
    if (lower is None) != (lower_inc is None) or (upper is None) != (upper_inc is None):
        return False
    if lower is None and upper is None:
        return approved_all
    return (lower is None or upper is None or lower < upper
            or (lower == upper and lower_inc and upper_inc))


def matches(version, lower, lower_inc, upper, upper_inc):
    return (version is not None
            and (lower is None or version > lower or (lower_inc and version == lower))
            and (upper is None or version < upper or (upper_inc and version == upper)))


def validate_version_model():
    n = normalize_version
    for raw, expected in (("0.00", (0,)), ("01.002.0", (1, 2)),
                          ("1.0.0.0.0.0.0.1", (1, 0, 0, 0, 0, 0, 0, 1)),
                          ("999999999999999", (999999999999999,))):
        require(n(raw) == expected, f"Normalize: {raw}")
    for raw in ("", "1.2rc1", " 1", "1 ", "1..2", "1.", "v1", "-1", "1.*",
                "١", "1234567890123456", "1.1.1.1.1.1.1.1.1"):
        require(n(raw) is None, f"Unexpected support: {raw}")
    require(n("1.2") == n("01.2.0") < n("1.10"), "Numeric ordering")
    lo, hi = n("1.2"), n("2")
    require(valid_range(lo, True, hi, False), "Valid interval rejected")
    for raw, expected in (("1.1", False), ("1.2.0", True), ("1.9", True),
                          ("2.0", False), ("2.1", False), ("1.2rc1", False)):
        require(matches(n(raw), lo, True, hi, False) == expected, f"Range: {raw}")
    require(matches(n("2.0"), lo, False, hi, True), "Inclusive upper")
    require(not matches(n("1.2"), lo, False, hi, True), "Exclusive lower")
    require(valid_range(lo, True, lo, True) and matches(n("01.2.0"), lo, True, lo, True),
            "Exact interval")
    require(not valid_range(lo, True, lo, False), "Empty interval")
    require(not valid_range(hi, True, lo, True), "Inverted interval")
    require(not valid_range(None, True, hi, False), "Invalid unbounded flags")
    require(valid_range(None, None, hi, True) and matches(n("0"), None, None, hi, True),
            "Unbounded lower")
    require(valid_range(lo, True, None, None) and matches(n("999"), lo, True, None, None),
            "Unbounded upper")
    require(not valid_range(None, None, None, None)
            and valid_range(None, None, None, None, approved_all=True)
            and matches(n("3"), None, None, None, None),
            "All-versions condition must be explicitly approved by importer")
    print("PASS: reference version normalization, numeric ordering, unsupported input and interval boundaries")


def main():
    data = json.loads((DOCS / "schema_contract.json").read_text(encoding="utf-8"))
    tables, columns = validate_structure(data)
    validate_fds(tables, columns)
    validate_version_model()
    print("M2 static validation passed (DDL, SQL constraints, RLS and workflows not executed).")


if __name__ == "__main__":
    main()
