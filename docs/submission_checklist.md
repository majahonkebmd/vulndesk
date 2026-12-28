# M10 — final delivery checklist

Official course deadline: January 3, 2027 (NDHU Term Project Guide slide 4).
The course asks for an individual online DB application, open-source DBMS, browser/smartphone UI, registration/login/error handling, create/insert/delete/update/query operations, design lifecycle, program and data resources, test cases/results, readme, final report PDF and demo video ≤10 minutes.

| Item | Status / location |
| --- | --- |
| FR-01–FR-14 and NFR-01–06 traceability | Implemented; tests and limitations documented |
| Requirements, conceptual ER, 15 relations/20 FK roles | docs/01–04, data dictionary, schema contract, ER diagram |
| Relational mapping and normalization exceptions | docs/03_schema_mapping.md, 04_normalization.md; report sections 2–3 |
| Explicit migrations and seed provenance | db/schema/, db/seed/, M4 docs |
| Registration, login, errors, CRUD, queries | M5–M8 actual tests and demo runbook |
| Concurrency/rollback/audit and role isolation | Actual M5/M7 tests and standalone claim demo |
| M9 public and synthetic benchmark evidence | benchmarks/results/, public raw files owner local |
| M10 regression and PostgreSQL restart | 141 passed in 14.61s, concurrency 1 passed in 0.68s, fixture persistence PASS |
| Actual report PDF and editable source | docs/report/ |
| Actual screenshot and ER | report figures and landscape diagram |
| Clean Windows Compose project and named-volume survival | **Pending owner run**; docs/07_deployment.md |
| Public-data ZIP with source, verified bundle + raw evidence | **Pending owner packaging**; scripts/package_submission.py |
| 9:30 demonstration plan | demo/demo_script.md |
| Recorded video ≤10 minutes | **Pending owner recording** |
| Final GitHub release/tag | **Only after approval and final verification** |
| e-Learning submission | **Pending owner upload and confirmation** |

Do not publish real passwords, .env, private logs or local machine credentials. Confirm instructor's file naming, size limits and whether PDF must also be uploaded separately. Report currently makes pending acceptance explicit; revise with actual Windows result before final submission. Preserve raw evidence instead of pasting selected successful timings alone.
