# M8 verification — 2026-12-28

## Environment

- Base repository: main at aab290ced72e3ede31c78884997b0f33202a193c (merged M7 PR #9); source blobs verified against GitHub SHA-1.
- Linux isolated local PostgreSQL 16.2, Python 3.12.16, pinned project dependencies, SCRAM-SHA-256 TCP authentication; isolated test database `vulndesk_test`, actual restricted `vulndesk_web` login. PostgreSQL server was stopped after each verification run.
- Browser: local headless Chromium against a temporary Flask test server with fictional M7 fixture data and a real restricted database connection.
- No production/development data, live vulnerability scans or external services used for testing. Windows Docker and real-catalog benchmark were not run in this environment.

## Commands and actual results

| Check | Actual |
| --- | --- |
| `python scripts/validate_m8.py` | PASS: Python compilation, parameterized read query, grouped current matches, bounded lists, deadline and route/template sources |
| `python -m pytest -q tests/test_dashboard.py tests/test_end_to_end.py` (isolated PostgreSQL) | 5 passed in 3.82s |
| `python -m pytest -q` (fresh isolated PostgreSQL cluster) | 134 passed in 13.78s (0 failed, 0 skipped); earlier full run 134 passed in 18.81s |
| `git diff --check` | PASS |

### New live cases

| Case | Evidence / expected versus actual | Result |
| --- | --- | --- |
| DASH-01/03 | Empty own-team report: 2 assets, 0 findings/tickets, six zero groups; no actor/pending/inactive sees zero authorized assets | PASS |
| DASH-01/02/03 | Multiple CWEs and EPSS snapshots: blue 6 current matches (3 critical, 1 medium, 2 unknown); all teams 11; green 5. KEV first, latest EPSS and stable ordering; 10-item cap | PASS |
| DASH-02 | Two nonclosed tickets, one due today and one overdue; closed historical ticket excluded; active tickets survive noncurrent finding; exactly one overdue row | PASS |
| DASH-03, UI-02 | Guest/inactive redirect; pending 403; analyst/viewer only own team; admin all/team; malformed 400; unauthorized/nonexistent 404; filtered overdue/active lists | PASS |
| UI-03, integration | HTTP registration, pending denial, real admin approval/login, asset create/edit, software add/update, catalog, match, create/claim/start/resolve/close, five audit events, zero open tickets, logout | PASS |

### Browser checks

Headless Chromium navigated the actual application as a fictional analyst, using form login and verified RLS access. At 1280, 390 and 360 CSS-pixel widths, dashboard, inventory, CVE catalog, findings, tickets and ticket detail loaded (HTTP 200); document width did not exceed viewport, and the overdue link returned the expected one-ticket filtered list. Dashboard screenshots were visually inspected; a second complete browser run passed after mobile scroll guidance was added; mobile metric/severity cards wrap while wide tables are intentionally horizontally scrollable. Desktop and mobile are not a comprehensive accessibility audit.

## Remaining acceptance

Run the existing Windows Docker test profile with the latest M8 branch, check migrations and health, and manually exercise the final demonstration using the real local loaded data. M9 measures performance; M10 performs clean deployment and final video/report packaging.

## Windows acceptance and merge (user-provided terminal evidence)

On 2026-12-28 the user ran the offline validator successfully, then the Windows Docker test profile reported **134 passed in 6.22s**. The migration check reported all migrations applied and checksums match; the development application/database containers were healthy and the environment check reported PostgreSQL 16.16 with SELECT 1: PASS. PR #10 was verified merged (commit 87a8959e4767b8781f130b2d1c20bd98f6252051). The user did not separately provide a manual real-catalog browser walkthrough.
