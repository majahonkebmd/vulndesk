# VulnDesk — Requirements analysis (M1)

**System:** A database-driven vulnerability management and remediation tracking system  
**Course:** Database Systems (CSIE30600 / CSIEB0290 / DS_10160), National Dong Hwa University  
**Baseline:** VulnDesk project proposal, implementation plan, supplied requirements draft, and Term Project Guide slides 2–4.

## 1. Problem and scope

VulnDesk connects public vulnerability intelligence with fictional team-owned software inventories. A user searches the catalog, identifies potential exposures by matching stored product/version records, prioritizes findings, and tracks remediation tickets. It is a browser-based relational database application using PostgreSQL and Flask.

In scope: registration/login, account and team administration, inventory CRUD, CVE search/details, stored-record matching, prioritization, remediation workflow, audit history and dashboard. Public catalog records are imported by a separate loader, not edited by ordinary application users.

Out of scope: live host/network scanning, exploitation, automatic patch deployment, real organization data, production security certification, and a guarantee of vulnerability detection. A finding is a potential exposure requiring analyst review. Missing data and unsupported applicability criteria must not be presented as proof that a system is safe.

## 2. Actors and permissions

| Action / access | Unauthenticated | Pending | Viewer | Analyst | Administrator |
| --- | --- | --- | --- | --- | --- |
| Register/login | Yes | Login already registered | Login | Login | Login |
| Approval notice and logout | No | Yes | Logout | Logout | Logout |
| Read public catalog | No | No | Yes | Yes | Yes |
| Read assets/software/findings/tickets/audit/dashboard | No | No | Own team | Own team | All teams |
| Create/update/delete assets/software | No | No | No | Own team | Selected team |
| Refresh and review findings | No | No | No | Own team | Selected team |
| Create, comment, advance and close tickets | No | No | No | Own team; lifecycle rules apply | Selected team; lifecycle rules apply |
| Claim open ticket for self | No | No | No | Own team | No; assign an eligible analyst instead |
| Assign/reassign tickets to eligible analysts | No | No | No | No (self-claim only) | Selected team |
| Approve/change/deactivate/delete accounts | No | No | No | No | Yes |
| Create/rename/delete empty teams | No | No | No | No | Yes |
| Import or modify public catalog | No | No | No | No | No (separate controlled loader) |
| Direct edit/delete audit history | No | No | No | No | No |

Every request must be authenticated and authorized on the server; hidden buttons are not authorization. Pending and admin accounts have no team by design. Viewer and analyst must have exactly one team. Admins use an explicitly selected target team for operations; they do not become members of that team. Inactive users have no application access. A user cannot confer privileges on themselves. M5 implements least-privilege and database isolation.

## 3. Functional requirements and acceptance conditions

| ID | Requirement / authorized action | Acceptance conditions (planned tests, not executed yet) |
| --- | --- | --- |
| FR-01 | **Registration.** Self-register username/password, optional email/full name. | Username 3–30 ASCII letters/digits/underscore, case-insensitive unique; password ≥10 characters, confirmation matches, hash only; email optional, valid and unique ignoring case if provided. New role pending, no team; no user-controlled role/team. Invalid or duplicate input rejected safely. |
| FR-02 | **Login/logout.** Authenticate active users by username/password. | Generic failure for unknown or wrong credentials; atomic five-failure lockout for ten minutes; successful login resets failures; expired lockout permits retry; inactivity expiry (proposed 30 minutes), invalidated logout, deactivation invalidates access. Pending users see approval notice only. No credential leakage. |
| FR-03 | **Account approval and management.** Administrator assigns role/team, deactivates users or deletes unreferenced users. | Viewer/analyst requires existing team; pending/admin no team. Reject unauthorized changes, invalid role combinations, removal of last active admin, and deletion of users with ticket/audit references. Reassign active work before changing assignee's eligibility. |
| FR-04 | **Asset create/read/update.** Analyst manages own-team assets; admin acts in selected team. | Nonblank hostname unique within team (case-insensitive), optional valid host IPv4/IPv6, environment prod/staging/dev and criticality 1–5. Other teams inaccessible. Reject duplicate/invalid input and implicit team transfer. |
| FR-05 | **Installed software CRUD.** Manage product/version records on authorized assets. | Product must exist, original version text nonblank; duplicate asset/product/version rejected. Unsupported version can be recorded and visibly flagged unmatchable; no inferred range. Update/remove only authorized records. |
| FR-06 | **Asset deletion.** Remove own-team asset with no ticket history. | Cascade software and findings only when no historical ticket references any finding; otherwise entire deletion rejected with understandable message and history retained. |
| FR-07 | **Asset search and filters.** Search hostname/IP, environment, criticality and product where supported. | Return only authorized assets, combined filters match expected fixture, deterministic paginated order, readable empty result. |
| FR-08 | **Vulnerability catalog.** Authorized search by CVE ID/description, severity, KEV membership and vendor/product. | Show matching paginated rows with exact filters; detail displays supported affected ranges, CWE names, source KEV details and latest dated EPSS; absent scores shown unknown. No unauthorized write; unsupported criteria not broadened. |
| FR-09 | **Inventory match/refresh.** Analyst or admin runs stored-record matching for authorized team. | Join by canonical product and supported version predicates; exact and inclusive/exclusive bounds respected; duplicate matches result in one asset–CVE row; first_seen preserved; last_seen/current_match updated appropriately; no-match and re-exposure preserve history. No network contact or exploitation. |
| FR-10 | **Prioritized findings.** Authorized users view ranked potential exposures. | Use documented deterministic CVSS v3.1, KEV membership, latest EPSS and criticality policy; clear unknown scores and current_match; stable tie-breaking, no cross-team data. Ranking is a heuristic, not probability of compromise. |
| FR-11 | **Remediation ticket workflow.** Create from a finding; claim, advance state, comment, resolve/close. | Priority 1–4; due date snapshot; ≤1 non-closed ticket per finding; two concurrent eligible claimants yield exactly one winner; explicit allowed transitions and eligible same-team assignee; verified actor, same transaction for state and audit; close requires documented review and outcome. |
| FR-12 | **Audit trail.** Authorized users view complete chronological ticket event history. | Creation, claims, transitions, assignment changes and comments are attributed and append-only; unauthorized view/modify/delete rejected, failure rolls back ticket and associated event; ordered by (created_at,event_id). |
| FR-13 | **Dashboard and reporting.** Authorized team summaries. | Accurate counts by severity (including unknown), top-priority current matches, non-closed overdue tickets based on internal SLA; aggregate grain prevents join inflation; admin can scope teams, never viewer/analyst cross-team. |
| FR-14 | **Team administration.** Administrator creates, renames and deletes teams. | Team names nonblank and unique ignoring case; reject non-admin and any deletion while users or assets reference team. |

Detailed business rules and M2 decisions are in [decisions.md](decisions.md); data attributes are in [data_dictionary.md](data_dictionary.md).

## 4. Non-functional requirements

| ID | Requirement | Acceptance/evidence |
| --- | --- | --- |
| NFR-01 | Security and confidentiality | Argon2id hashes, parameterized SQL, CSRF, safe session cookies, authenticated identity, restricted non-owner application DB role, RLS on team-owned data, default-deny; two-team/all-role direct SQL and route tests. |
| NFR-02 | Error detection and integrity | Server validation plus database constraints; rollback failed operations. Map SQLSTATE 23505/23514/23503/23502 to friendly messages; no stack traces or secret details in responses. |
| NFR-03 | Performance | Provisional p95 end-to-end search/dashboard < 1 s on measured dataset; compare equal queries before/after performance indexes, preserve integrity indexes, warm-up + 20 repeats, record actual results and misses. |
| NFR-04 | Usability | Responsive simple browser UI, keyboard-accessible forms, explicit errors/empty states, phone-width test. |
| NFR-05 | Reproducibility | Fresh Docker startup with README, versioned schema initialization, bundled compressed processed seed and manifest; offline data after dependencies/images are present; no destructive ordinary restart. |
| NFR-06 | Accountability and data history | Preserve timestamps, score dates, source metadata, finding/ticket histories; state and audit changes atomic; prevent unauthorized edits/deletes. |

## 5. Input/error contract

| Input or SQL error | User-facing behavior |
| --- | --- |
| Invalid syntax, domain, missing field | Field-level validation; no DB mutation |
| 23505 unique | Already exists / conflict |
| 23514 check | Invalid value or operation |
| 23503 foreign key | Record in use or invalid reference |
| 23502 not-null | Required field missing |
| Wrong username/password, locked/inactive user | Generic authentication failure; no account enumeration |
| Unauthorized action | Deny without confirming existence of another team's protected record |
| Concurrent claim loser | Conflict; refresh current ticket state |
| Internal/unexpected failure | Generic error, server-side sanitized logging and rollback |

## 6. Course compliance matrix

| Term Project Guide requirement | VulnDesk evidence / target | Status |
| --- | --- | --- |
| Individual online DB application; open-source DBMS | Flask/PostgreSQL and Docker local server | Environment verified (M0); full application pending |
| Browser/smartphone UI | Responsive pages, phone-width usability test | M8 planned |
| Register/login/error detection | FR-01/02; NFR-02 | M5 planned |
| Create, insert, delete, update, query backend | Schema creation, assets/software/teams/users, findings/ticket CRUD and queries | M3–M8 planned |
| Requirement analysis and ER design | This document; [conceptual design](02_conceptual_design.md) | M1 design baseline |
| Mapping/normalization | docs/03_schema_mapping.md, docs/04_normalization.md | M2 planned |
| App design, testing and deployment | docs/05_app_design.md, tests/test_cases.md, docs/07_deployment.md | M0 deployment foundation verified; remaining planned |
| Program/data/resources, test cases/results, README | Repository and processed seed manifest | M4–M10 planned |
| Analysis/design documentation and final report PDF | Final report and design appendix | M10 planned |
| Demo video ≤10 minutes | End-to-end walkthrough | M10 planned |
| e-Learning submission by Jan 3, 2027 | Verify submission requirements and upload | Pending |

Instructor confirmation still needed: combined or separate PDFs and e-Learning upload size. Aim for a video within 10 minutes as stated on guide slide 4. The project schedule prioritizes mandatory database features over optional visual enhancements.

## 7. M10 implementation-status update

The above matrix describes the M1 baseline. At M10, FR-01–FR-14 are implemented and traced to the executed PostgreSQL suite; see tests/test_cases.md, tests/results/m10_validation.md, and the combined report PDF. M9 public benchmarking and 137-test Windows Docker acceptance passed and PR #11 merged; M10 local 141-test regression, independent concurrent claim test and fresh fixture PostgreSQL restart passed. The responsive desktop/mobile evidence is from M8. The official combined analysis/design and final report PDF is generated with disclosed limitations. Fresh Windows named-volume acceptance, actual private public-data ZIP construction, video recording and e-Learning upload remain pending owner actions. Course formatting/upload constraints remain to be confirmed rather than assumed.
