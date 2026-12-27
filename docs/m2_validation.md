# VulnDesk — M2 validation evidence

## Scope and baseline

- Git baseline: merged M1 on main, commit `0d4b3c6b409bb32ace0bb9fe1b64cae1f8b52533`.
- Design documents: [mapping](03_schema_mapping.md), [normalization](04_normalization.md), [machine-readable contract](schema_contract.json), [decisions](decisions.md).
- Offline validation run on the M2 document working copy with the unchanged M1 ER model and traceability files, 2026-12-27.
- No Docker, external vulnerability feeds, or live database required for this checker. No application code or SQL migrations changed.

## Reproduction

From the repository root:

```bash
python scripts/validate_m1.py
python scripts/validate_m2.py
```

Observed output, both scripts exit 0:

```text
PASS: 15 entities, primary identifiers and diagram attributes covered in dictionary
PASS: 20 relationship roles; identifying and optional-participation checks
PASS: 14 functional and 6 non-functional requirements traced; 10 decisions
PASS: rendered ER overview present
M1 static validation passed (runtime schema, constraints, and workflows not yet implemented).
PASS: 15 relations match conceptual entities, logical attributes and primary identifiers
PASS: 20 foreign-key roles, types, optionality and retention rules; 9 unique rules
PASS: 15 logical relations satisfy 2NF/3NF/BCNF under declared global FDs
PASS: physical asset_software partial dependency identified (not 2NF/3NF/BCNF)
PASS: conditional CVSS/score and fixed-SLA dependencies; present-email alternate key
PASS: reference version normalization, numeric ordering, unsupported input and interval boundaries
M2 static validation passed (DDL, SQL constraints, RLS and workflows not executed).
```

## Acceptance and limits

| Design deliverable | Evidence |
| --- | --- |
| Relational mapping | All conceptual entities/attributes and identifiers mapped; 20 explicit FK roles; PostgreSQL type/nullability and uniqueness targets specified. |
| FD/normalization analysis | Attribute closure and minimal candidate-key enumeration under declared whole-relation FDs; documented physical and conditional exceptions; lossless/dependency-preserving decomposition examples. |
| Version semantics | Independent Python reference cases for dotted numeric versions, equivalence, unsupported values, inclusive/exclusive/exact and unbounded ranges. |
| Integrity and lifecycle | Planned enforcement, deletion policy, and transaction contracts documented; no database execution evidence yet. |

The checker is not a SQL compiler or a proof that all business FDs have been identified. It verifies consistency against the declared contract and its reference algorithm, not an implemented PostgreSQL parser or the behavior of live database constraints. Logical vector values are treated as atomic semantic domains; a strict interpretation of physical arrays and predetermined SLA policy is explicitly qualified in the normalization report. The M3 milestone must implement and test core DDL, including negative tests for domains, FKs, uniqueness and version functions. Importer validation, authorization/RLS and transactional workflow behavior are tested in their later milestones.
