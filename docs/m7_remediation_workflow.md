# M7 — Stored-record matching, risk, remediation and audit

**Status:** Implemented and verified on Windows Docker. M1–M7 offline source checks, three new unit tests, Jinja compilation and mock renders of four workflow templates passed. The cumulative live suite passed all 129 tests in 4.96s; migration 010, checksum validation, service health and connectivity passed. M6 baseline: 113 tests passed in 3.43s, PR #8 merged.

## Implementation

- **FR-09:** Team-scoped supported product/version match by canonical product ID and `public.version_matches`. One deduplicated (asset, CVE) finding, immutable first_seen, monotone last_seen and last_checked_at. No supported match marks history noncurrent without deleting it, changing ticket state or automatically closing a finding. A false-to-true re-exposure returns fixed/accepted-risk findings to open while retaining closed ticket history. Unsupported software is counted and cannot match even all-version criteria. No live scanning, exploitation, remediation execution or external network contact.
- **FR-10:** Read-only `public.finding_risk` security-invoker view with one row per finding and optional latest dated EPSS and active ticket. Risk is a transparent heuristic, ordered by KEV membership, CVSS v3.1 descending unknown last, EPSS descending unknown last, asset criticality descending and finding ID ascending. The current-match filter is distinct from finding status. Findings can be filtered, paginated and viewed by authorized team.
- **FR-11:** Open finding → open unassigned ticket; one nonclosed ticket per finding. Priority P1–P4 snapshots internal due date as UTC creation date + 7/14/30/90 days. A current supported match is not mandatory for creating a ticket on an open finding because incomplete evidence may warrant review. A closed/fixed/accepted-risk finding does not automatically generate new work. Admins assign/reassign; eligible active same-team analysts self-claim; transitions and closure require the assignee or admin. Fixed closure requires an explicit review note, a recorded no-match and a fresh supported-version no-match check. Accepted risk is admin-only. Closed tickets cannot reopen; authorized analysts/admins may comment.
- **FR-12:** Each successful creation, claim/assignment, transition, reassignment or comment appends one event in the same transaction. Actor and old/new status or assignee derived from database state. Event writes cannot be performed directly as the restricted web role; event history is ordered by (created_at,event_id). Participant display names are scoped to the authorized ticket.

## Transaction and permission design

Migration 010 introduces no new public base table or changes to the 15-table relational contract. It creates a protected `vulndesk_workflow` schema, narrowly granted security-definer RPCs and invoker risk view. All functions use fixed trusted search paths; helper functions and direct finding/ticket/event DML remain ungranted. Existing RLS and FK/unique/check constraints remain active.

A conservative shared transaction advisory lock uses the M5 admin eligibility key 1447316789. The lock_actor helper acquires it before revalidating the actor and taking user row locks. Mutation routines subsequently lock the team, asset, finding and ticket rows. Existing M5 administrator mutations use the same lock. Before-statement asset/software mutation triggers also acquire this lock, avoiding an inventory write racing the refresh/closure predicate. The application uses READ COMMITTED and refuses workflow calls at other isolation levels. Concurrent claims serialize; only the winner changes status and records a claim event. Assignment versus deactivation uses the same guard. The coarse lock serializes writes across teams and is intentionally simple for this course prototype; M9 can measure contention and redesign if justified. Privileged owner maintenance and catalog corrections are offline/separate controlled operations, not concurrent app writes.

| Action | From | To | Actor / required data |
| --- | --- | --- | --- |
| Create | open finding, no active ticket | open | Analyst own team / admin selected finding; priority |
| Claim | open | claimed | Same-team analyst self |
| Assign | open | claimed | Admin, active same-team analyst |
| Reassign | claimed/in_progress/resolved | unchanged | Admin, different active same-team analyst |
| Start | claimed | in_progress | Assignee/admin |
| Resolve | in_progress | resolved | Assignee/admin; review note |
| Return | resolved | in_progress | Assignee/admin; reason |
| Close fixed | resolved | closed | Assignee/admin; reviewed no supported match, verification note |
| Close accepted risk | resolved | closed | Admin; review note |
| Comment | any | unchanged | Same-team analyst/admin; nonblank note |

Comments and review notes are limited to 2,000 characters. Neither a match nor no-match is proof of vulnerability/exploitation/remediation. Public intelligence remains read-only, and external KEV due dates remain distinct from project internal SLA.

## Browser usage

The header now includes Findings and Tickets. Sign in with the existing M4 demo credentials:

1. As blue analyst, open Findings and refresh your team. To ensure a match in the demo, use the M4 seeded supported examples (or create a fictional inventory record using a supported affected product/version from the catalog). The catalog is a subset, not comprehensive.
2. Open a finding, create a ticket with a priority, claim it, start work, enter resolution review, then mark resolved.
3. To close as fixed, update the fictional inventory to a version outside the supported criterion, refresh matches, explicitly review and close. Review other installed versions and incomplete evidence; no automatic patching occurs.
4. Administrator can assign/reassign to eligible analysts and accept risk with explicit review. Viewers inspect findings, tickets and audit only; other teams cannot access the records.

## Upgrade from verified M6

```powershell
python scripts/validate_m7.py
docker compose --profile test rm -sf test-db
docker compose --profile test run --rm --build test
docker compose stop app
docker compose --profile migrate run --rm --build migrate
docker compose --profile migrate run --rm migrate python -m scripts.migrate --check
docker compose up --build -d --wait
docker compose exec app python -m scripts.check_env
```

Migration 010 adds routines/triggers/view and preserves previous SQL files and all data. No seed reimport or volume reset. Do not run the development upgrade until the disposable test profile passes.

## Validation

- Existing M1–M6 source checks passed, all previous migration bytes unchanged.
- Three M7 unit tests on IDs, priority/SLA, actions and notes passed. All source compiles. All templates parsed with system Jinja; four new pages rendered against mock records including escaped audit notes and read-only viewer controls.
- Thirteen new live cases in `tests/test_m7_workflow.py`: supported range deduplication, trailing-zero and boundary behavior, unsupported version exclusion, refresh history, risk ordering/unknowns, all four SLA deadlines, one concurrent claimant, claim versus deactivation, complete fixed/accepted-risk/reassignment lifecycle, stale false match guard, re-exposure, cross-team and direct DML denial, forced audit insert failure rollback, and HTTP/CSRF/viewer behavior.
- User-provided Windows Docker output for the M7 implementation commit `c8dafa12aeac2d3e7d9a12004c5fef6bd252a2a3`: `python scripts/validate_m7.py` passed all source checks and three standalone unit tests. The fresh disposable PostgreSQL test profile reported **129 passed in 4.96s** (113 prior + 3 unit + 13 live cases).
- Development upgrade applied `010_remediation_workflow.sql` and provisioned the restricted web login. The separate checksum check returned `All migrations applied; checksums match.` The rebuilt app and PostgreSQL containers were healthy.
- Environment: Python 3.12.16, Flask 3.1.2, psycopg 3.2.12, pytest 8.4.2, PostgreSQL 16.16. Development database `vulndesk_dev`: `SELECT 1: PASS`.
- These results verify the automated integration and migration checks; a separate manual browser demonstration has not been reported. Performance/contention benchmarking remains M9 scope.

References: [PostgreSQL 16 explicit locking](https://www.postgresql.org/docs/16/explicit-locking.html), [CREATE TRIGGER](https://www.postgresql.org/docs/16/sql-createtrigger.html), [transaction isolation](https://www.postgresql.org/docs/16/transaction-iso.html).
