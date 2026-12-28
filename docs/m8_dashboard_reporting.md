# M8 — Dashboard, reporting and integrated verification

## Scope

M8 completes FR-13 and the integrated application flow without creating base tables, changing the applied migration files, granting additional privileges or adding performance indexes. The existing 15-table logical design and M7 write routines remain intact.

| Feature | Implementation |
| --- | --- |
| Landing page | Approved accounts redirect from / to /dashboard/. Pending accounts retain the approval notice; logged-out users receive the sign-in redirect. |
| Scope | Admin may select a team or all teams; analysts/viewers are scoped to their verified own team. Explicit unauthorized/nonexistent IDs produce 404; invalid syntax produces 400. RLS remains independent of the route guard. |
| Summary | Authorized assets, current potential exposure pairs, non-closed tickets and overdue tickets. |
| Severity | Critical, high, medium, low, none and unknown. Empty buckets display zero; total is current asset–CVE matches, not distinct CVEs or all catalog entries. |
| Priorities | Up to 10 current findings, ordered by KEV, CVSS descending NULLS LAST, latest available EPSS descending NULLS LAST, criticality and finding ID. Accepted-risk matches may remain current; this is a prioritization heuristic. |
| SLA | Active means any non-closed ticket including resolved-awaiting-closure. Overdue means internal due date strictly before the current UTC date (today is not overdue). Historical/noncurrent findings may still have active tickets. |
| Drill-downs | Dashboard cards link to scoped inventory, current findings with severity, and ticket lists with Active or Overdue filters. Existing pagination preserves filters. |
| UI | Shared dashboard navigation, responsive metric grid, zero/empty states, labeled scrollable tables and phone-width horizontal-scroll guidance. No external web assets required. |

## Database design and query

`db/queries/dashboard.sql` is a single bound-parameter statement called by `app/repositories/reports.py` under the restricted web connection. A CTE defines the optional team filter; row-level security and the security-invoker `finding_risk` view still constrain visibility. All metrics and limited ordered result lists are taken from the same statement snapshot. The one-row-per-finding view uses uniquely identified assets, vulnerability severity, latest EPSS, KEV and at most one active ticket. Severity GROUP BY operates before any ticket aggregation; the independent ticket CTE joins to the unique finding ID. No link through multiple CWEs or historical EPSS snapshots can inflate counts.

The statement returns scalar totals and JSON aggregates; the repository fills absent severity groups with 0 in a fixed display order. Counts and top lists do not derive from paginated results. The query is intentionally not indexed or benchmarked in M8; M9 must compare baseline and indexed execution with the same dataset.

## Verification

See [M8 test results](../tests/results/m8_validation.md). Five new live cases cover empty scope, zero counts, multi-CWE/multi-EPSS deduplication, ranking, UTC due-date boundary, closed-ticket exclusion, active noncurrent history, four roles and direct URLs, and an HTTP registration-to-audit workflow against real PostgreSQL.

The cumulative 134-test suite passed on a fresh isolated PostgreSQL 16.2 instance with real password-authenticated restricted login. A Chromium browser smoke test on fictional test data checked 1280, 390 and 360 CSS-pixel viewports, key list/detail routes and overdue drilldown. It is not a claim of production performance, a full accessibility audit, or a Windows Docker run. The user's later Windows Docker acceptance logs confirmed 134 tests in 6.22s, migration checksum match, both services healthy and PostgreSQL 16.16 connectivity. PR #10 is merged. A manual real-catalog browser walkthrough was not separately evidenced.

## Local verification (Windows Docker)

```powershell
python scripts/validate_m8.py
docker compose --profile test rm -sf test-db
docker compose --profile test run --rm --build test
docker compose --profile migrate run --rm migrate python -m scripts.migrate --check
docker compose up --build -d --wait
docker compose exec app python -m scripts.check_env
```

No M8 migration is needed. Verify that all prior migrations have been applied. Sign in using existing authorized local demo accounts; inspect the dashboard at desktop and phone widths, select admin team scopes, open the severity and ticket drill-downs, and follow the workflow to audit history. Do not reset the development volume.
