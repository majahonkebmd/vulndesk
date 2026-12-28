# Planned test cases — M1 requirements traceability

**Status:** M1 design-stage test specification. All cases below are **planned**, not executed. M0's six runtime tests are separately recorded in docs/m0_environment.md. Later milestones must record actual results, environment, fixture versions, and commands in tests/results/.

Use deterministic fictional teams A/B, viewer and analyst per team, pending and inactive users, one global administrator and two eligible analysts in team A. Use supported catalog records with hand-calculated version ranges, known/unknown scores and a dated EPSS series. Each negative test checks no unauthorized mutation, no leaked data, and transaction rollback where applicable. Independent PostgreSQL connections are required for race tests.

## Functional requirements

| Requirement | Case IDs, inputs and expected outcomes | Milestone |
| --- | --- | --- |
| FR-01 | AUTH-01 valid registration → pending, no team, hash stored; AUTH-02 invalid username/short password/confirmation mismatch → safe validation error; AUTH-03 case-variant duplicate username or supplied email → reject; AUTH-04 posted privileged role/team → ignored/rejected, pending only | M5 |
| FR-02 | AUTH-05 valid login/logout → session rotation then invalidation; AUTH-06 unknown username/wrong password → same error; AUTH-07 five failures → ten-minute lockout, expiry and success reset; AUTH-08 >30 min inactivity → deny; AUTH-09 inactive account and deactivated live session → deny | M5 |
| FR-03 | ADMIN-01 approve pending as viewer/analyst with existing team → allowed; ADMIN-02 invalid role/team pairing or non-admin direct request → denied; ADMIN-03 deactivate/reassign ineligible analyst/last-admin protection → enforce; ADMIN-04 delete unreferenced account vs referenced account → allowed vs blocked with history preserved | M5/M7 |
| FR-04 | ASSET-01 create/update valid own-team asset → persisted; ASSET-02 invalid IP/environment/criticality and duplicate case-variant hostname → reject; ASSET-03 other-team access or submitted team transfer → deny | M6 |
| FR-05 | SOFT-01 add existing product/version → persisted; SOFT-02 update/remove authorized software → correct record only; SOFT-03 duplicate row or nonexistent product → reject; SOFT-04 suffix/unsupported version recorded and flagged, unauthorized edit denied | M6 |
| FR-06 | ASSET-04 delete asset with software and no ticket history → cascade permissible children; ASSET-05 delete asset whose finding has a closed/open ticket → reject entire operation and preserve history | M6/M7 |
| FR-07 | ASSET-06 combined hostname/IP/environment/criticality/product filters and page boundary with fixtures in two teams → exact, stable, authorized results | M6 |
| FR-08 | CVE-01 search ID/description, severity/KEV/vendor/product filters → correct set; CVE-02 pagination stable without duplicates; CVE-03 detail with multiple CWEs and affected ranges → correct details; CVE-04 missing score, latest dated EPSS, ransomware unknown, and forbidden write → displayed honestly or denied | M6 |
| FR-09 | MATCH-01 exact and lower/upper exclusive/inclusive boundary cases → expected matches; MATCH-02 numeric dotted/leading/trailing-zero comparison → equivalent; MATCH-03 unbounded/inverted/equal-exclusive ranges → explicit supported semantics or reject; MATCH-04 suffix and compound applicability → unsupported, no false broadening; MATCH-05 repeat scan → same unique findings, first_seen unchanged; MATCH-06 software removal/re-scan → current_match false, status/history retained; MATCH-07 re-exposure after fixed/accepted → open for review without old ticket modification; MATCH-08 other-team refresh request → denied/scoped | M7 |
| FR-10 | RISK-01 missing CVSS or EPSS sorted and shown unknown; RISK-02 equal signal tie → finding_id order; RISK-03 newest available EPSS and KEV/criticality compared → documented order; RISK-04 current-match filter and team scoping → exact authorized list | M7 |
| FR-11 | TKT-01 create ticket with chosen priority → unassigned open and SLA snapshot; TKT-02 create second non-closed ticket → conflict; TKT-03 two eligible analysts concurrently claim → one winner; TKT-04 valid start/resolve/return/close sequence → correct states/timestamps; TKT-05 illegal transition or missing review note → rollback; TKT-06 other-team/viewer/inactive claim → deny; TKT-07 injected audit error → state and event rolled back; TKT-08 admin assignment/reassignment to ineligible or other-team user → deny, eligible → pass; TKT-09 fixed requires no supported current match and explicit review, accepted risk requires admin, closed work remains historical | M7 |
| FR-12 | AUDIT-01 creation/claim/status/assignment/comment each posts correctly ordered event; AUDIT-02 actor/old-new assignee integrity → verified identities; AUDIT-03 ordinary direct insert/update/delete audit → deny; AUDIT-04 other-team read → deny, comment added to authorized closed record → append-only | M7 |
| FR-13 | DASH-01 counts by severity incl unknown and multiple joins → no inflation; DASH-02 internal due_date overdue and top current risks → expected; DASH-03 viewer/analyst own team, admin explicit scope and inactive/pending deny | M8 |
| FR-14 | TEAM-01 admin creates unique nonblank team; TEAM-02 rename valid and reject duplicate case variant/non-admin; TEAM-03 delete empty team only, referenced team blocked | M5 |

## Non-functional, database and deployment validation

| Requirement | Case IDs and expected outcomes | Milestone |
| --- | --- | --- |
| NFR-01 | RLS-01 pending and missing context deny operational rows; RLS-02 viewer can read own data but cannot mutate; RLS-03 analyst own-team only for reads/writes even direct paths and other-team IDs; RLS-04 admin explicit scope, role grants, transaction-local reset, non-owner service; AUTH-10 CSRF, injection input and credential hash/no secrets tests | M5–M8 |
| NFR-02 | ERR-01 duplicate unique (23505); ERR-02 domain/check (23514); ERR-03 reference (23503); ERR-04 not-null (23502): friendly messages, rollback. SCHEMA-01 exactly 15 tables on fresh DB; SCHEMA-02 PK/FK/unique/partial constraints; SCHEMA-03 optional vs required values, unknowns; SCHEMA-04 delete restrictions/atomic cascades | M3/M5 |
| NFR-03 | PERF-01 freeze dataset and benchmark four queries, before/after with integrity indexes retained; PERF-02 equal result counts/sets and raw durations, median/p95, plan/buffers, index size; PERF-03 measure search/dashboard HTTP p95 against <1s provisional target, report actual | M9 |
| NFR-04 | UI-01 usable phone-width layout; UI-02 accessible form error/feedback/empty states; UI-03 complete browser workflow and deterministic pagination | M8 |
| NFR-05 | SEED-01 manifest/checksum/source/skip counts; SEED-02 FK-safe idempotent fixture loader; SEED-03 offline seed from bundle; DEPLOY-01 clean Docker run; DEPLOY-02 insert known probe after schema, recreate containers without volume removal, verify record; DEPLOY-03 safe explicit reset confined to disposable database | M3/M4/M10 |
| NFR-06 | CONC-01 independent sessions on same open ticket → exactly one success and one claim event; CONC-02 forced audit error → neither state nor event persists; audit/score date/source history retained | M7 |

## Result evidence template

For each execution, record case ID, fixed inputs, command, expected, actual, pass/fail, environment/commit and artifact location. No pass/fail claim is made until a test has actually run.

## M5 implemented test evidence (runtime verified)

`test_m5_setup.py` verifies creation and additive configuration upgrade (3 offline tests passed). `test_m5_auth.py` exercises actual restricted-role grants and RLS, account approval, lockout, logout, session expiry, CSRF and administration on the isolated PostgreSQL test profile. The Windows Docker run reported 98 tests passed in 2.21s; migration 009 and checksum validation, healthy services and connectivity passed. See docs/m5_auth_isolation.md. Follow-up M7–M8 workflow and final UI tests remain planned.

## M6 implemented test evidence (runtime verified)

| Test function in `test_m6_inventory_catalog.py` | Requirements / cases |
| --- | --- |
| access and team isolation | ASSET-03, SOFT-04, RLS-01/02/03/04 |
| asset CRUD and validation; explicit admin team | ASSET-01/02/03 |
| software CRUD, unsupported and duplicate | SOFT-01/02/03/04 |
| asset cascade and history restrict | ASSET-04/05 |
| asset filters and pagination | ASSET-06 |
| catalog exact filters, detail, unknowns and pagination | CVE-01/02/03/04 |

Six dependency-free validation tests passed; all nine new live test cases passed as part of the cumulative Windows Docker run (**113 passed in 3.43s**). Both development containers became healthy and PostgreSQL connectivity passed. See docs/m6_inventory_catalog.md.

## M7 implemented test evidence (Windows Docker verified)

| Test | Requirements / cases |
| --- | --- |
| deduplicated refresh, bounds, repeat and no-match history | MATCH-01/02/03/04/05/06 |
| risk order, dated EPSS, missing scores, scope | RISK-01/02/03/04 |
| ticket creation, P1–P4 SLA, duplicate active ticket | TKT-01/02, AUDIT-01/02 |
| concurrent claims and claim versus admin deactivation | TKT-03/06, CONC-01, ADMIN-03 |
| full lifecycle, stale match, closure, re-exposure, comments | MATCH-07, TKT-04/05/09, AUDIT-01/04 |
| admin assignment/reassignment and acceptance | TKT-06/08/09 |
| missing context, forbidden DML and cross-team scope | MATCH-08, RLS-01/02/03/04, AUDIT-03/04 |
| injected audit failure rolls back ticket and finding | TKT-07, CONC-02 |
| Flask HTTP, CSRF, viewer access and escaped event notes | NFR-01/02, AUDIT-02/04 |

Three dependency-free validation tests passed. All 13 new live cases passed as part of the cumulative Windows Docker run (**129 passed in 4.96s**). Migration 010, checksum check, healthy development services and PostgreSQL 16.16 connectivity passed. M6 baseline was 113 passed in 3.43s. See docs/m7_remediation_workflow.md; manual browser demonstration and performance benchmarks are not claimed.

## M8 implemented test evidence

Five new live cases in `test_dashboard.py` and `test_end_to_end.py` passed (FR-13 DASH-01/02/03, UI-02/03, NFR-01). Cumulative suite: **134 passed in 13.78s** on isolated PostgreSQL 16.2 with the real web database role. Chromium smoke checks: desktop 1280px, mobile 390px and 360px, key workflow pages and overdue drilldown. See [actual results](results/m8_validation.md) for case mapping and limitations. The existing FR-01–FR-14 regression evidence remains valid; Windows Docker acceptance also passed (134 tests in 6.22s, current migration checksums and healthy services). M8 merged in PR #10.

## M9 implemented test evidence

PERF-01 and PERF-02: two formal synthetic experiments with identical before/after catalog/operation fingerprints and exact SQL result signatures, all integrity indexes retained, 20 repeats and 3 warm-ups per case/condition, eight analyzed plans per run. The selected matching index reduced median latency by 32.77%, with an index-only scan; the rejected extra EPSS candidate did not demonstrate a reliable benefit. PERF-03: actual HTTP p95 of 569.43 ms catalog and 971.47 ms dashboard on the final synthetic run, with possible concurrent test contention during the final dashboard HTTP case. All 137 tests passed on isolated PostgreSQL 16.2. See [M9 evidence](results/m9_validation.md). Public-catalog/Windows verification remains pending.

## M10 submission verification

| Case | Expected | Actual |
| --- | --- | --- |
| DEPLOY-01 | All ten migrations applied to fresh isolated DB, seed and full app tests | Local PostgreSQL 16.2 fixture PASS; Windows fresh Compose project pending |
| DEPLOY-02 | Probe and committed data unchanged through restart | Linux PostgreSQL stop/start PASS (m10_local_persistence.json); Windows Docker named-volume check pending |
| DEPLOY-03 | No destructive operation against existing development project | Capture is read-only and accepts only dedicated owner; separate Compose project documented |
| PKG-01 | Public bundle/manifest, 240 samples, eight plans, report, repository files, persistence evidence; ZIP CRC/checksums | Package path and synthetic rejection tests PASS; actual public ZIP pending on Windows |
| CONC-01 | Two sessions, one success and one conflict/claim event | Standalone concurrency demo PASS |
| Regression | All 141 tests | PASS in 14.61s (Linux PostgreSQL 16.2), Windows M10 pending |

See [M10 validation record](results/m10_validation.md).
