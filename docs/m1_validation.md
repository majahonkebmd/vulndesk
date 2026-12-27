# M1 — Design validation evidence

## Scope

M1 reviewed the supplied project proposal, latest implementation plan, four initial requirements/ER/design/SQL drafts, and NDHU Database Systems Term Project Guide and ER model lecture. The design keeps the 15-entity baseline (8 catalog + 7 operational) and records deviations explicitly in conceptual design and decisions. The original supplied drafts and repository SQL placeholders remain unmodified.

## Reproduce static validation

From repository root, run:

```bash
python scripts/validate_m1.py
```

Observed output:

```text
PASS: 15 entities, primary identifiers and diagram attributes covered in dictionary
PASS: 20 relationship roles; identifying and optional-participation checks
PASS: 14 functional and 6 non-functional requirements traced; 10 decisions
PASS: rendered ER overview present
M1 static validation passed (runtime schema, constraints, and workflows not yet implemented).
```

The key-level ER export was rendered with Graphviz from `docs/er_diagram/overview.dot` and visually inspected; the Mermaid source and full relationship table retain every distinct role. To regenerate the SVG (Graphviz optional):

```bash
dot -Tsvg docs/er_diagram/overview.dot -o docs/er_diagram/overview.svg
```

## Review checklist

- [x] Review course guide and proposal; preserve all FR-01–FR-14.
- [x] Define four roles and cross-team boundaries.
- [x] Reconcile identifying/non-identifying and optional/mandatory relationships.
- [x] Document all 15 entities, attributes, identifiers, alternate uniqueness and deletion policy.
- [x] Trace every functional and non-functional requirement to planned test cases.
- [x] Record D01–D10 policy choices and unresolved implementation details for M2.
- [x] Render key-level ER illustration; static relationship and document consistency checks pass.
- [ ] User review and merge.

This validates design documentation, not database runtime behavior. No new database schema was created or executed and no requirement-level runtime tests were claimed. M2 will finalize relational mapping and normalization; M3 and later milestones will enforce and test the design. Decisions D01/D02/D05/D07/D10 are proposed prototype policies requiring review, not validated external standards.
