# VulnDesk
## A database-driven vulnerability management and remediation tracking system
National Dong Hwa University · Department of Computer Science and Information Engineering

**Individual Database Systems Term Project — Final Report and Design Documentation**

Submitted by: Dlamini Majahonke Banele

Course: CSIE30600 / CSIEB0290 / DS_10160 · Autumn 2026

Report date: December 28, 2026

Repository: https://github.com/majahonkebmd/vulndesk

### Abstract
VulnDesk is a browser-based relational application that integrates public vulnerability intelligence with fictional team-owned software inventory and a remediation workflow. PostgreSQL 16 enforces integrity, role-based access and coordinated transactions; Flask provides registration, approval, login, inventory CRUD, catalog queries, findings, tickets, audit history and dashboard reporting. The implemented design comprises 15 domain relations and 20 foreign-key roles, with documented normalization qualifications. The actual public catalog contains 8,049 CVEs and 31,677 catalog rows. Controlled before/after measurements showed a 32.77% reduction in median matching latency on a synthetic range-heavy workload and 11.737% on the public catalog, without changing results; other query medians increased. The M10 local PostgreSQL suite passed 141 tests; the previous Windows M9 suite passed 137. A real server restart retained the synthetic probe and data. Final Windows fresh-volume acceptance, recorded demo and e-Learning upload are separate owner actions. This prototype does not scan hosts, validate exploits or establish confirmed compromise.

**Keywords:** relational database, vulnerability management, PostgreSQL, normalization, row-level security, transactions, indexing, remediation.

<!-- pagebreak -->
# Contents
| Section | Topic |
|---|---|
| 1 | Background, requirements and scope |
| 2 | Conceptual design and relational mapping |
| 3 | Functional dependencies and normalization |
| 4 | Architecture, deployment and schema implementation |
| 5 | Public dataset, preprocessing and matching |
| 6 | Application security, integrity and transactions |
| 7 | Requirements traceability and verification |
| 8 | Performance evaluation: controlled synthetic experiment |
| 9 | Performance evaluation: actual public dataset |
| 10 | Browser demonstration |
| 11 | Deployment, release and limitations |
| 12 | References and reproducibility |
| Appendix A | Complete conceptual ER overview |

**How to read this report.** Sections 1–6 document the complete database application design lifecycle. Sections 7–10 provide test and experimental evidence, including the actual Windows public dataset results and screenshot. Section 11 states reproducibility steps and the distinction between verified local work and remaining submission actions. Supplementary machine-readable schema, migration SQL, exact test cases and full raw synthetic measurements are included with the source code. Appendix A is a landscape A3 key-level ER diagram; use zoom/landscape printing to read the cardinalities.

<!-- pagebreak -->
# 1. Background, requirements and scope
Organizations need to relate public vulnerability records to installed products and versions, then retain remediation decisions and accountable work history. A searchable list alone does not represent the relationship among users, assets, vulnerabilities and tickets. VulnDesk addresses this gap as an individual online database application for the NDHU course [1]. Public data sources provide complementary indicators: NVD CVE records, MITRE CWE classifications, CISA KEV entries, and dated FIRST EPSS scores [2–5]. CVSS v3.1 indicates technical severity [6], not organization-specific risk.

### Objectives and boundaries
- Model and normalize the public catalog and operational relations, then implement constraints and relational queries.
- Provide registration/login, authorized CRUD, search, stored-record matches, ranking, ticket workflow, history and summary reporting.
- Verify access isolation, concurrency, rollback and query correctness with an actual open-source PostgreSQL DBMS.
- Measure the physical design trade-offs and provide reproducible local Docker deployment plus a portable processed snapshot.

The inventory is fictional; no live host, network or real organization's records are probed. A match is a potential exposure requiring review, not a verified exploit. Missing metrics and unsupported criteria remain unknown; they do not establish safety.

### Actor permissions
| Actor | Authorized activities |
|---|---|
| Unauthenticated | Register and sign in only |
| Pending | Approval notice and logout; no operational or catalog access |
| Viewer | Read catalog and own-team assets, findings, tickets, dashboard |
| Analyst | Viewer reads; own-team inventory writes, refresh, ticket claim/action and authorized comments |
| Administrator | Manage accounts/teams; explicit target team for writes; all-team reads, eligible analyst assignments and permitted closure |
| Owner seed/migration service | Explicit schema initialization and catalog import, separate from HTTP; no end-user access |

Registration always creates a pending account with no team. Viewer/analyst membership must be exactly one team; admins and pending accounts have none. Authorization is enforced in routes and in the restricted database role, not by hiding buttons. Complete FR-01–FR-14 and NFR-01–06 requirements and acceptance cases are in the repository design documents.

<!-- pagebreak -->
# 2. Conceptual design and relational mapping
The ER model separates public facts from operational data. The overview in Appendix A preserves all entities, primary identifiers, cardinalities and nullable participation. The machine-readable schema contract defines columns, types, FK actions and checks; the full ER-to-schema mapping and data dictionary are included in the submission. Lecture 09 mapping steps are applied to regular entities, dependent identity, 1:1, 1:N and M:N associations [1].

| Relation (8 catalog, 7 operations) | Primary key | Main foreign-key references / meaning |
|---|---|---|
| vendor | vendor_id | Canonical vendor identity |
| product | product_id | vendor_id → vendor; unique vendor/name |
| vulnerability | cve_id | CVE description/dates, nullable CVSS |
| cwe | cwe_id | Weakness classification |
| vulnerability_cwe | cve_id, cwe_id | Both parents; many-to-many |
| kev_entry | cve_id | CVE dependent 0..1; source due date/known status |
| vuln_affected_product | affected_id | CVE + product; nullable supported range bounds and inclusivity |
| epss_score | cve_id, score_date | CVE + date discriminator; probability, percentile |
| team | team_id | Unique team name |
| app_user | user_id | Optional team; role, password hash, login state |
| asset | asset_id | Team; host, environment, criticality |
| asset_software | asset_id, product_id, version_text | Asset + product; generated normalized version |
| finding | finding_id | Asset + CVE; unique pair and match/history state |
| ticket | ticket_id | Finding; creator/nullable assignee → user |
| ticket_event | event_id | Ticket; optional actor/old and new assignee → user |

**Relationship semantics.** Product belongs to exactly one vendor. KEV entry is optional per vulnerability; a CVE can have multiple CWE links, affected ranges and dated EPSS scores. Assets belong to exactly one team; software entries require an existing asset/product; findings refer to one asset and CVE. One finding may have historical tickets, but at most one can be nonclosed. Events are existence-dependent on tickets but use an independent surrogate event ID. There are 20 FK roles including separately referenced actor and assignee roles. RESTRICT protects history and referenced identities; CASCADE on selected catalog/asset associations is allowed only when it cannot erase ticket history.

<!-- pagebreak -->
# 3. Functional dependencies and normalization
The design follows the dependency analysis and normalization method of Lectures 10–11 [1]. Atomic application-domain values are represented in 1NF; repeated relationships and dated observations occupy separate rows. Under declared global functional dependencies (FDs), the logical schema reaches BCNF: each nontrivial determinant is a superkey. This claim is qualified for physical and conditional derivations.

| Relation(s) | Principal logical determinants | Qualification |
|---|---|---|
| vendor, team | ID or case-insensitive name | Alternate key enforced |
| product | product_id or vendor/name | Vendor facts not replicated |
| vulnerability, cwe | CVE ID or CWE ID | CVSS vector-to-score conditional FD |
| vulnerability_cwe | (CVE, CWE) | Key-only association |
| kev_entry | CVE ID | Optional dependent relation |
| vuln_affected_product | affected_id | Null-safe range identity uniqueness |
| epss_score | (CVE, date) | Repeated scores are dated rows |
| app_user | user_id or username | Unique present email conditional |
| asset | asset_id or team/hostname | Team name not repeated |
| asset_software logical | (asset, product, version text) | Physical generated column below |
| finding | finding_id or (asset, CVE) | Current match history separately maintained |
| ticket | ticket_id | Fixed SLA policy conditional |
| ticket_event | event_id | Event facts separate from current ticket |

### Explicit exceptions and decomposition
The generated physical attribute version_norm depends on version_text alone within the composite asset_software key. Thus this physical relation has a partial FD and is not 2NF, 3NF or BCNF as stored; the underlying logical relation is normalized. The generated column intentionally supports correct numeric comparison without application-side parsing inconsistency. For CVSS records with a complete base vector, vector determines the calculated score in that conditional subset. With a fixed SLA policy, priority and the UTC creation date determine the original due date; the persisted due_date is an intentional policy snapshot, not a promise that future policy applies retroactively. Present email is a conditional alternate key, not a universal non-null candidate key.

Decomposing a flattened vendor/product relation on vendor_id and CVE/CWE into separate entities plus association tables eliminates duplication. Decomposing ticket and ticket_event on ticket_id preserves the event grain and prevents overwriting historical facts. The child-to-parent required-FK joins are lossless relative to their child grain; optional participation needs an outer join to preserve unmatched parents. Cross-row rules and role policy require constraints or transactions beyond FDs.

<!-- pagebreak -->
# 4. Architecture, deployment and schema implementation
The browser communicates with Flask through loopback HTTP. Routes validate requests and CSRF tokens, then repositories execute bound SQL through psycopg. Jinja renders shared forms, navigation, tables and dashboard. PostgreSQL is the authoritative store and enforces constraints, views and policies independently of the interface.

| Layer | Actual implementation |
|---|---|
| Browser | Responsive HTML/Jinja templates and local stylesheet; no external assets needed |
| Application | Python 3.12.16, Flask 3.1.2, psycopg 3.2.12, argon2-cffi |
| Database | PostgreSQL 16; 15 domain relations; metadata/auth schemas separate |
| Owner tools | Migration runner, web-role provisioning, public bundle import |
| Deployment | Docker Compose app/db, isolated test and benchmark profiles; named development volume |
| Validation | pytest 8.4.2, static validators, SQL plans and actual browser smoke tests |

### Migration history and physical integrity
| Order | Responsibility |
|---|---|
| 001, 002 | Version functions and user/team foundation |
| 003, 004 | Catalog, inventory, findings, tickets, events |
| 005, 007 | Integrity indexes/constraints, read views |
| 008 | Seed import metadata (outside domain relations) |
| 009 | Restricted web role, login/session functions and RLS |
| 010 | Matching and transactional ticket workflow |
| 011 | Product-first covering index (selected by measurements) |

Ten explicitly ordered, checksum-tracked SQL migrations are applied transactionally by an owner service. The gap at 006 is not an applied migration; 006_seed_support.sql is a reserved file. Normal app startup does not execute destructive initialization or reseeding. Integrity includes PK/FK, required values, CHECK domains, case-insensitive unique names, null-safe affected range identity, one finding per asset-CVE and a partial unique index on nonclosed tickets. FKs preserve historical tickets/events. Data errors map to friendly messages and transactions roll back on failure.

### Reproduction service boundaries
Development app runs as a restricted non-owner database login; migration/seed services use the owner connection and are explicit. Database has no published host port. Test and benchmark clusters are disposable with their own internal networks. The development database resides in a named volume retained by regular Compose down/up. This is local course deployment, not a public production service.

<!-- pagebreak -->
# 5. Public dataset, preprocessing and matching
NVD quarterly publication-date sample covers 2023–2025, with the configured EPSS snapshot dated 2026-05-14. CVE ID years can differ from publication dates. The loader validates the compressed bundle, source manifest and checksums; exact replay is safe, different snapshots or an untracked preexisting catalog are refused. Public inputs are kept distinct from fictional team/inventory data.

| Public relation | Actual rows |
|---|---:|
| Vendor | 748 |
| Product | 1,118 |
| Vulnerability | 8,049 |
| CWE | 985 |
| Vulnerability-CWE | 8,627 |
| KEV entry | 27 |
| Affected-product range | 4,074 |
| EPSS score | 8,049 |
| **Total** | **31,677** |

The M4 first import and replay reported identical counts and bundle SHA-256 723122b1737a45a90c802c7193d73ff09f1616e9b27860961219321084da8325. Exact source release dates and hashes are in the owner’s verified local manifest. Import created two fictional teams, six users, six assets and six software records. Both teams' positive, negative and unsupported reference cases agreed with live PostgreSQL matching.

**Conservative scope.** Only supported numeric dotted versions and supported application CPE criteria are evaluated. Preprocessing counted 21,147 compound/negated configuration exclusions, 12,585 nonapplication/escaped criterion exclusions, 4,759 platform/edition exclusions, 311 unsupported versions and 246 CVEs without v3.1 metrics (different units, not additive rejection percentage). Preserve optional missing data. Range endpoints are canonical numeric arrays with explicit inclusivity; unsupported suffixes are flagged rather than silently stripped.

### Actual representative matching query
```sql
SELECT DISTINCT a.asset_id, ap.cve_id
FROM public.asset a
JOIN public.asset_software s ON s.asset_id = a.asset_id
JOIN public.vuln_affected_product ap ON ap.product_id = s.product_id
WHERE a.team_id = %s AND s.version_norm IS NOT NULL
  AND public.version_matches(s.version_norm, ap.ver_from,
      ap.from_inclusive, ap.ver_until, ap.until_inclusive);
```
Refresh uses the controlled team scope and deduplicates asset-CVE matches. Existing findings preserve first_seen and ticket history; current_match and last_checked_at distinguish stale matches and re-exposure. This is relational evaluation of a restricted applicability model, not actual compromise detection.

<!-- pagebreak -->
# 6. Application security, integrity and transactions
### Authentication and CRUD
Argon2id password hashes are stored rather than plaintext. Generic invalid/locked/inactive-login messages prevent ordinary account enumeration. Five failures trigger ten-minute lockout; inactivity expires after thirty minutes (absolute twelve hours). A signed browser cookie carries session state; the database holds a random session token digest and the authoritative active actor row. CSRF applies to mutations. Users register pending; admin changes role/team within a controlled routine. SQL uses bound parameters and server validation; no owner credentials are supplied to the browser.

Inventory and software CRUD enforce team ownership, valid references, required/unique fields and domain checks. Read-only catalog supports literal CVE/description search and severity/KEV/vendor/product filters with deterministic pagination. Invalid operations are denied, including deleting assets with ticket history. PostgreSQL RLS constrains the restricted web connection independently of the application route. Missing context denies access; approved users may see the public catalog, but cannot modify it.

### Prioritization, tickets and audit
The deterministic ranking uses KEV membership first, descending CVSS v3.1, latest imported EPSS, asset criticality, then finding ID. Null metrics sort last. EPSS is an estimate of observed exploitation activity, not proof or a local compromise probability. The dashboard reports current asset-CVE pairs and independently aggregates active and overdue tickets; internal SLA dates differ from CISA source deadlines.

| Ticket transition | Enforcement |
|---|---|
| Create → open | One nonclosed ticket per finding; internal SLA snapshot |
| Open → claimed | Eligible own-team analyst self-claims; admin may assign eligible analyst |
| Claimed → in_progress → resolved | Authorized actor and allowed state; required review where applicable |
| Resolved → closed | Fixed requires recorded and fresh supported nonmatch + review; accepted risk admin-only |
| Return / reassign / comments | Controlled policy, role/team checks and append-only audit |

A coarse transaction advisory lock serializes workflow writes and admin eligibility changes, with row locks and before-statement inventory triggers. A database-enforced partial unique index prevents duplicate active tickets. State changes and corresponding actor-attributed audit events commit together or roll back together. The independent race test verifies two analysts, exactly one successful claim and one conflict, one claim event. An injected audit failure verifies atomic rollback. Ordinary HTTP users cannot directly mutate finding/ticket/audit relations outside controlled routines. Coarse locking is conservative and may limit throughput under concurrent writes; this was not load-benchmarked.

<!-- pagebreak -->
# 7. Requirements traceability and verification
| ID | Implemented function | Evidence |
|---|---|---|
| FR-01 | Registration and input/duplicate checks | M5 auth tests |
| FR-02 | Login, logout, lockout, expiry, inactive | M5 auth tests |
| FR-03 | Admin approve, team/role, protected delete | M5 auth/admin tests |
| FR-04 | Asset create/read/update | M6 inventory live tests |
| FR-05 | Software CRUD, unsupported version | M6 inventory live tests |
| FR-06 | Asset delete/history protection | M6/M7 live tests |
| FR-07 | Asset search, filters, pagination | M6 live tests |
| FR-08 | Read-only public CVE catalog and details | M6 catalog live tests |
| FR-09 | Matching, supported boundaries, idempotency | M7 workflow tests |
| FR-10 | Deterministic risk rank and scope | M7 workflow tests |
| FR-11 | Ticket lifecycle, race and rollback | M7 workflow tests |
| FR-12 | Audit history and role protection | M7 workflow tests |
| FR-13 | Accurate dashboard, scope, SLA | M8 dashboard/integration |
| FR-14 | Admin team management | M5 auth/admin tests |

### Non-functional requirements and actual status
| ID | Requirement | Verification |
|---|---|---|
| NFR-01 | Security / confidentiality | Restricted login, role and direct SQL/RLS cases passed |
| NFR-02 | Error detection / integrity | Constraint/error mapping, schema contract, rollback passed |
| NFR-03 | Performance | Equal results, 20 repeats; public HTTP p95 below 1 s |
| NFR-04 | Usability | Desktop 1280 and mobile 390/360 CSS pixels browser smoke checks |
| NFR-05 | Reproducibility | Public exact seed replay, migration checks; local actual restart passed; Windows fresh project pending |
| NFR-06 | Accountability | Ticket event immutability, atomic audit and concurrency passed |

The M8 integrated HTTP test performs registration → approval → login → asset/software creation and edit → match → ticket claim/start → version change and refresh → resolve/close → audit inspection; unauthorized admin and cross-team direct URLs denied. The cumulative M10 isolated PostgreSQL run passed 141 tests in 14.61 s. A separate real concurrency test passed in 0.68 s. M9 Windows Docker passed 137 tests in 6.16 s (PostgreSQL 16.16). No M10 Windows result is asserted until the owner runs it. Detailed cases, evidence, and commands are preserved in tests/test_cases.md and tests/results/.

<!-- pagebreak -->
# 8. Performance evaluation: controlled synthetic experiment
M9 measures four SQL statements and two actual authenticated HTTP requests on a dedicated PostgreSQL cluster. Three warm-ups precede 20 client-time repetitions per condition. The same dataset and bound inputs are used; existing integrity indexes are retained. Ordered row counts/digests and measured-table fingerprints must match exactly; analyzed plans, buffers, raw timing samples and index sizes are captured. HTTP includes route/database/HTML response, not remote network or browser rendering.

The range-heavy synthetic dataset comprises 2,000 fictional CVEs, 2,000 products, 120,000 affected ranges, 6,000 EPSS rows, 60 assets, 120 software rows, 6,840 findings and 1,368 tickets. PostgreSQL 16.2 on Linux, Python 3.12.16. These figures are not actual public prevalence.

| Case | Baseline median ms | Indexed median ms | Median reduction |
|---|---:|---:|---:|
| Catalog | 179.748 | 203.726 | -13.340% |
| Matching | 27.159 | 18.260 | +32.769% |
| Risk ranking | 713.396 | 774.914 | -8.623% |
| Dashboard | 752.034 | 760.867 | -1.175% |
| HTTP catalog | 417.087 | 445.804 | -6.885% |
| HTTP dashboard | 769.975 | 838.038 | -8.840% |

### Index selection and execution plan
```sql
CREATE INDEX m9_affected_product_cve_idx
ON public.vuln_affected_product(product_id,cve_id)
INCLUDE (ver_from,from_inclusive,ver_until,until_inclusive);
```
The existing unique range identity begins with CVE; the join begins with product ID. The covering B-tree enabled an index-only scan, zero heap fetches, 80 versus 1,850 shared hits (95.68% reduction) and a median improvement of 32.77% (1.49×). Its size was 13,574,144 bytes. All 1,140 matching rows and all four SQL results matched exactly. A two-index trial achieved a Q2 reduction of 42.47%, but Q3 slowed and its measured plan did not list the EPSS index. The extra EPSS candidate was rejected; all evidence is preserved. Storage/write maintenance and lack of benefit to other medians are trade-offs. Synthetic HTTP p95 reached 569.43 and 971.47 ms; part of the latter timing overlapped independent regression tests, so it is not a clean latency guarantee.

<!-- pagebreak -->
# 9. Performance evaluation: actual public dataset
The owner's Windows Docker run on PostgreSQL 16.16 used the verified public catalog and 60 fictional assets (120 software rows, 307 findings, 61 tickets/events). Both conditions returned 64 matching rows; the benchmark reported exact measured data and query result equivalence with original integrity indexes intact. Twenty samples per case per condition, after three warm-ups. The following are the developer-supplied terminal summary (run 20261228T135028133467Z), not independently inspected public raw plans.

| Case | Before median ms | After median ms | Before p95 ms | After p95 ms | Improvement |
|---|---:|---:|---:|---:|---:|
| Catalog | 402.161 | 433.288 | 412.913 | 442.194 | -7.740% |
| Matching | 1.338 | 1.181 | 1.659 | 1.345 | +11.737% |
| Risk | 386.143 | 427.735 | 399.799 | 432.263 | -10.771% |
| Dashboard | 387.526 | 429.394 | 396.584 | 439.216 | -10.804% |
| HTTP catalog | 778.820 | 859.496 | 795.376 | 873.487 | -10.359% |
| HTTP dashboard | 407.200 | 447.931 | 415.309 | 460.248 | -10.003% |

**Result:** the final matching index reduces the public median by 0.157 ms (11.737%, 1.133×). Both indexed HTTP p95 values are below the provisional 1 s threshold. Other median durations increased. The range-heavy synthetic and smaller supported public ranges differ in distribution and workload; results are not pooled. The fixed measurement order and warm caches do not isolate CPU/load/cache effects or establish production throughput. No other performance benefit is claimed. The local public raw samples, eight plans, checksums and manifest must accompany the submission ZIP.

### Matching improvement across workloads
![Matching indexed versus baseline normalized](figures/matching-comparison.png)
Bar lengths are indexed median / baseline median, normalized to 100% separately for each dataset. The absolute before/after medians are displayed. Different distributions explain why absolute latency is not directly comparable.

<!-- pagebreak -->
# 10. Browser demonstration
The screenshot below is the actual M8 Chromium desktop smoke-test dashboard on fictional fixture records (1280 CSS pixels). Six current matches are grouped once by severity, with one active/overdue ticket and a bounded ranked list and ticket drill-down. The full 390-pixel mobile screenshot is retained separately at docs/report/figures/dashboard-mobile.png. These are demonstration records, not public catalog totals or actual organizational exposures.

![Dashboard desktop at 1280 CSS pixels](figures/dashboard-desktop.png)

<!-- pagebreak -->
# 11. Deployment, release and limitations
### Reproduce the application
1. Install Docker Desktop/Compose and Python 3.12; extract or clone the submission repository. Run python scripts/setup_env.py to generate independent local-only secrets.
2. Invoke docker compose --profile migrate run --rm --build migrate; start with docker compose up --build -d --wait; verify migration history and SELECT 1 connectivity.
3. Verify supplied data/processed/catalog.json.gz and manifest.json; run docker compose --profile seed run --rm seed --demo; choose a new local-only password. Run seed again to verify already_imported/already_loaded. Open http://127.0.0.1:8000.
4. Run docker compose --profile test run --rm --build test and the separate concurrency demo. Use the M10 fresh-project procedure in docs/07_deployment.md for port 8001 and restart acceptance; create a probe asset and compare the read-only snapshots around regular down/up. Do not remove the intended volume.
5. Record the demo video (≤10 min) using demo/demo_script.md. Run scripts.package_submission with verified public raw results and persistence JSON. The script verifies source and data files, timing signatures, plan files, ZIP CRCs and checksums. Submit the ZIP and video by January 3, 2027, subject to course e-Learning format and size requirements [1].

### Actual status
M9 Windows: 137 tests passed; 011 applied; checksum and health confirmed. M10 Linux: 141 tests passed; fresh ten-migration fixture, seed, probe and read-only table digests preserved through actual PostgreSQL stop/start; exact replay preserved state. Passing local restart evidence is in tests/results/m10_local_persistence.json. This is not a Docker named-volume recreation or actual public catalog fresh-install run. Windows acceptance and archive creation need the owner's local bundle, plans and passing fresh-project persistence evidence. The demo must be recorded by the owner, and upload is not asserted.

### Limitations and conclusion
VulnDesk demonstrates the entire database design and implementation lifecycle, including meaningful joins, constraints, relational associations, normalization, row-level security, concurrency and measured physical design. The conservative applicability subset excludes complex CPE conditions and vendor-specific version schemes; no indication of matching proves exploitation or absence of vulnerability. The local deployment is not production-certified; broader applicability modeling, more score snapshots, larger concurrent load tests and deployment hardening are future work. The chosen matching index is supported by two datasets, not a general acceleration of every query. The remaining course actions are fresh Windows acceptance, actual ZIP verification and the recorded video/submit step.

<!-- pagebreak -->
# 12. References and reproducibility
[1] National Dong Hwa University, Database Systems (CSIE30600 / CSIEB0290 / DS_10160), Term Project Guide, slides 2–4, Fall 2026; Lecture 09 ER-to-Relational Mapping; Lectures 10–11 Relational Database Design and Normalization; Lectures 13–14 Transactions and Concurrency Control.

[2] NIST National Vulnerability Database, Vulnerability APIs and API guidance. https://nvd.nist.gov/developers/vulnerabilities and https://nvd.nist.gov/developers/start-here

[3] MITRE, Common Weakness Enumeration Downloads. https://cwe.mitre.org/data/downloads

[4] CISA, Known Exploited Vulnerabilities Catalog. https://www.cisa.gov/known-exploited-vulnerabilities-catalog

[5] FIRST, Exploit Prediction Scoring System data. https://www.first.org/epss/data

[6] FIRST, Common Vulnerability Scoring System v3.1 specification. https://www.first.org/cvss/v3-1/specification-document

[7] PostgreSQL Global Development Group, PostgreSQL 16 documentation: constraints, generated columns, row security, transactions and EXPLAIN. https://www.postgresql.org/docs/16/

[8] Pallets Projects, Flask documentation. https://flask.palletsprojects.com/

[9] Docker, Compose documentation. https://docs.docker.com/compose/

[10] Dlamini Majahonke Banele, VulnDesk Individual Term Project Proposal, December 22, 2026; implementation plan and repository. https://github.com/majahonkebmd/vulndesk

### Supplementary artifacts
| Artifact | Repository path |
|---|---|
| Requirements, ER diagram, decisions | docs/01_requirements.md, docs/02_conceptual_design.md, docs/er_diagram/, docs/decisions.md |
| Schema / normalization / dictionary | docs/03_schema_mapping.md, docs/04_normalization.md, docs/data_dictionary.md, docs/schema_contract.json |
| App design and deployment | docs/05_app_design.md, docs/07_deployment.md |
| Data snapshot and provenance | data/processed/catalog.json.gz, manifest.json (local submission) |
| SQL migration and query source | db/schema/, db/queries/, benchmarks/queries.sql |
| Tests and actual evidence | tests/test_cases.md, tests/results/, benchmarks/results/ |
| Demo and submission runbook | demo/demo_script.md, scripts/package_submission.py |

<!-- erpage -->
# Appendix A. Complete conceptual ER overview
Eight public catalog entities/associations and seven operational entities/associations, with required/optional cardinalities and separate role references. The readable source is docs/er_diagram/overview.svg and its Graphviz DOT. This diagram represents domain entities; metadata and authentication support schemas are physical infrastructure rather than domain tables.
![Full entity relationship overview](figures/er-overview.png)
