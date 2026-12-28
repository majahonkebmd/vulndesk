# VulnDesk — Design decisions (M1 baseline + M2 refinement)

These are explicit project design contracts for review. M1 defined the conceptual baseline; M2 refines it into the [relational mapping](03_schema_mapping.md), [normalization analysis](04_normalization.md) and [schema contract](schema_contract.json). Database enforcement and runtime tests belong to M3 and later milestones. Neither M1 nor M2 changes executable DDL.

| ID | Decision and rationale | Verification target |
| --- | --- | --- |
| D01 | Preserve the original installed version text. For automatic matching support only non-negative decimal dotted components (at least one digit/component, up to 8 components and 15 digits/component); no suffixes, ranges, whitespace or arbitrary digit extraction. Strip leading zeros per component, remove trailing zero components but keep at least one; compare by numeric sequence with missing trailing zeros equivalent. Unsupported strings remain inventory data, with normalized value absent and an unmatchable label. | MATCH-01/02/03/04; strict parser and trailing-zero tests |
| D02 | Represent a supported affected interval by nullable lower/upper numeric vectors and a nullable inclusive flag for each. Exact = identical non-null bounds both inclusive; equal bounds with any exclusive endpoint invalid. Missing bound = unbounded on that side, inclusion flag NULL. Both bounds absent only for an explicitly supported all-versions condition. Skip unsupported versions/compound CPE applicability with reasons; do not flatten AND/negated platform constraints or ambiguous mappings into broad matches. | MATCH-01/03/04; loader provenance/skip tests |
| D03 | Retain 15 entities, correct optional team membership, ticket-event non-identifying relationship, complete attributes/keys. Viewer/analyst must have exactly one team; pending/admin none. Event uses its own surrogate key despite mandatory ticket FK; one or more events after successful creation. | M1 consistency checker; M3 foreign-key/role/unique tests |
| D04 | Severity is a derived view attribute, not stored in vulnerability. version_norm is a deliberately derived physical attribute dependent on version_text, not a new conceptual fact. Do not assert universal BCNF; M2 will analyze this dependency and each candidate key. | M2 FD/normalization document |
| D05 | Persist one finding per (asset,CVE); current_match represents last refresh's supported predicate result, not confirmed exposure or remediation. first_seen is immutable; last_seen is most recent successful match; last_checked_at records evaluation time. If no supported match, retain finding/history and set current_match false. After false→true re-exposure, set fixed/accepted_risk finding back to open for review; do not auto-create/reopen tickets. Unsupported information is flagged and false is not evidence of safety. | MATCH-05..08 |
| D06 | Use CVSS v3.1 if available; absent score/vector or EPSS record remains unknown. KEV flag indicates membership in imported snapshot, not proof of non-exploitation if absent. Ransomware_use nullable boolean: true/false only when source known; unknown NULL. Keep CISA source due_date separate from internal ticket due_date. | CVE-04, RISK-01/03; importer domain tests |
| D07 | Ticket lifecycle and ownership rules below. Only authorized active actors; eligible assignee = active analyst in finding asset's team; admin may assign/reassign across teams explicitly but cannot self-claim as an unteamed user. Creation/claim/transition/comment and required audit event atomic; history immutable. | TKT-01..09, AUDIT-01..04, CONC-01 |
| D08 | Normal app startup must never drop tables or silently reinitialize data. Fresh migrations are explicit and reset tooling is limited to disposable test/dev by deliberate confirmation. | DEPLOY-01/02; schema tests M3 |
| D09 | Browser supplies input, never trusted identity/team/role. Session identity verified server-side, then transaction-local DB context; restricted non-owner role, RLS USING/WITH CHECK and narrowly scoped functions; fail closed with missing context. Private service DB credentials not disclosed to end users. | RLS-01..04, AUTH and route tests |
| D10 | Deterministic provisional risk order: KEV membership in loaded snapshot (known member first), CVSS v3.1 descending with unknown last, latest EPSS descending unknown last, asset criticality descending, finding_id ascending. Label heuristic; filter current_match separately. Proposed internal SLA calendar days per priority: P1=7, P2=14, P3=30, P4=90; snapshot due date at creation, at UTC calendar date + SLA days. Distinct from external CISA deadlines. M2 retains this provisional policy and snapshots the deadline; implementation pending. | RISK-01..04, TKT-01, DASH-01..03 |

## Ticket and finding lifecycle contract

| Operation | State before | State after | Authorized actor and guard |
| --- | --- | --- | --- |
| Create ticket | No non-closed ticket | open, unassigned | Analyst own team or admin selected team; priority and current finding review; snapshot SLA; append created event |
| Claim | open/unassigned | claimed | Active same-team analyst self-claim; single atomic update; append claimed event |
| Assign | open/unassigned | claimed | Admin selects active same-team analyst; append claimed/assigned event with assignee identifiers |
| Start work | claimed | in_progress | Current assignee or admin selected team; append status_changed |
| Resolve | in_progress | resolved | Current assignee or admin; note required; append status_changed; finding remains in_progress pending closure |
| Return for work | resolved | in_progress | Current assignee or admin; reason required; append status_changed |
| Close | resolved | closed | Current assignee or admin; explicit review note; fixed outcome requires no supported current match and explicit verification; accepted_risk requires admin decision. Store resolution and closed_at; update finding status to fixed/accepted_risk |
| Reassign | claimed/in_progress/resolved | unchanged | Admin selects another eligible same-team analyst; append reassigned including previous/new IDs |
| Comment | any status, including closed | unchanged | Authorized analyst of team or admin; nonblank note; append comment |
| Re-exposure | finding fixed/accepted_risk, prior current_match=false | finding open | Refresh from false to true; existing closed tickets unchanged; separate new ticket may be created |

A finding is open until ticket work begins (claim/start sets in_progress) and becomes fixed or accepted_risk only when a resolution is explicitly reviewed and the ticket closes. No automatic finding closure from missing match evidence. Ticket status is not automatically changed by refresh; if a currently fixed/accepted_risk finding becomes exposed again, the previous closed ticket remains historical. Only one non-closed ticket allowed; a closed ticket is not reopened. A subsequent remediation cycle creates a separate ticket; claiming applies only to an existing open ticket. All transitions must validate current actor, team and active role under the same transaction. Deactivation/team/role change for an assigned analyst requires reassignment of non-closed work first. A last active admin cannot be removed or demoted.

### Audit facts

For every successful ticket creation/claim/status change/reassignment/comment, append one event per logical action. Record actor (mandatory for user actions), time, event type, old/new status when relevant, old/new assignee where applicable, and review/comment text. Failed actions leave no event; ordinary application users cannot directly insert fabricated events or modify/delete them. Optional actor is reserved for explicitly authorized system maintenance events, not missing authentication. If historical users are referenced by tickets/events, deactivate instead of deleting.

### Canonical identity and data retention

- Vendor and product names canonicalized by loader (trim and case-insensitive canonical identifier); no silent merge of ambiguous products. Product identity within vendor. Data source snapshots and unsupported skip counts in manifest.
- Team, usernames, supplied emails and team-scoped hostnames unique ignoring case; trim nonblank text. Pending accounts have no team; admin is global. Team changes for analysts/viewers with non-closed assigned tickets require reassignment first.
- Public catalog read-only to all application actors; data corrections go through controlled loading. Do not delete catalog records referenced by operations; cascading catalog-only child links allowed for deliberate unreferenced catalog maintenance.
- Delete an asset only if no tickets exist (including closed) under any finding; then remove associated software/findings. Delete users only if no ticket or audit reference; do not delete tickets/events through application. Teams delete only if no users/assets. FK restrict/transaction enforcement to be mapped in M2/M3.
- Known vs unknown: normalized version missing is unsupported, null CVSS/EPSS unknown, KEV absence only not present in imported snapshot. Risk values are signals, not confirmed exploitation.

## M2 refinements and implementation handoff

M2 retains the ten M1 decisions and makes their target enforcement explicit. The following choices are design defaults for the course prototype, subject to review before implementation; they are not external industry standards.

- **D01/D02 (version and affected interval):** use a generated immutable BIGINT[] normalization of supported original version strings, canonical non-negative numeric components, trailing-zero elimination (minimum length one), lexicographic numeric ordering, paired nullable bound/inclusive fields, and NULL-aware uniqueness for identical affected criteria. Both bounds absent is accepted only with explicit supported all-versions provenance from the importer. Unsupported inputs stay available as inventory facts but never automatically match.
- **D03/D04 (schema and normalization):** all 15 relations and 20 FK roles retained. Use explicit PK/FK types and RESTRICT by default with limited documented CASCADE. Case-insensitive uniqueness for canonical names and usernames; nullable email is only a conditional identifier. The normalization document formally distinguishes global key dependencies from generated-version, CVSS-vector and fixed-policy deadline dependencies.
- **D05 (finding refresh):** unique (asset_id,cve_id), monotone review timestamps, deduplicated matches and one evaluation timestamp per refresh; no automatic ticket creation or closure. Re-exposure opens fixed/accepted-risk finding for review; previous history remains.
- **D06 (public metrics):** preserve score-only or unknown CVSS data; if a vector is supplied validate consistent CVSS v3.1 base score during source import. Check source timestamp order and KEV due date not earlier than date_added; reject/report anomalous data rather than invent dates.
- **D07/D09 (workflow and authorization):** one active ticket per finding is an integrity index, not a benchmark-only index. All user workflow events require an authenticated actor, one atomic append per action and immutable history. Serialize updates using a consistent user→team→finding→ticket locking order (global admin eligibility changes serialized first if necessary); reread state after locks. Use restricted non-owner role and transaction-local verified context in M5/M7.
- **D08 (DDL):** dependency-ordered, explicit, non-destructive schema setup. Performance-only indexes are deferred to M9; integrity constraints remain in both benchmark conditions.
- **D10 (risk and SLA):** retain the provisional ranking and P1–P4 = 7/14/30/90 calendar days. Priority and creation time immutable; store due date as a creation-time snapshot, not a value silently recomputed after later policy changes. Internal deadlines are distinct from KEV source due dates.

**Next — M3:** implement SQL functions for canonical versions, tables, keys, checks and relation integrity and run real PostgreSQL integration tests; later milestones implement ingestion, RLS, and workflow transactions. See [M2 validation evidence](m2_validation.md) for the design-only test results.

## M4 ingestion refinements (implemented and verified)

- Default NVD subset: seven days per quarter during 2023–2025, not comprehensive coverage; expanded and pilot options are explicit. Use a fixed dated EPSS snapshot and record actual CWE, KEV and source metadata. Report actual counts, not a promised data volume.
- Accept positive, flat OR application CPEs only when identity, attributes and numeric ranges are supported; preserve source-supported all-versions semantics. Skip unsupported/compound cases rather than broadening exposure.
- Canonicalize valid CVSS v3.1 base metrics and independently cross-check their score; preserve missing values and distinguish external KEV dates from internal ticket deadlines.
- Seed one coherent verified snapshot per database. Batch insert all eight catalog relations transactionally; record the bundle and manifest digests in a separate metadata schema, refuse mixed/untracked data and verify count consistency on replay. Append 008 without modifying any applied M3 migration.
- Demo data is fictional, deterministic except salted credential hashes, and local-only. Synthetic catalog sources are test-only. A demo replay never resets an existing account or mutates inventory.

## M5 authorization implementation

Use a separate restricted web login and technical digest-only session table; a 30-minute idle and 12-hour absolute expiration; server-side session revocation; transaction-local session digest resolved to an active actor. RLS covers all 15 public relations; catalog and workflow tables are read-only at M5. Serialize admin eligibility changes via an advisory transaction lock. M7 will use the documented user→team→finding→ticket order for workflow mutations. No existing base relation or applied migration was changed. See [M5 implementation](m5_auth_isolation.md).

## M7 matching and workflow implementation

D05/D07/D09/D10 implemented as migration 010 without changing the 15 domain relations or prior migrations. A coarse database-wide transaction advisory lock (same key as M5 admin eligibility) precedes workflow authorization and user/team/asset/finding/ticket row locks; before-statement inventory triggers acquire the same lock, so refresh and closure cannot race inventory edits. Application transactions use READ COMMITTED. A new ticket may be opened for an open finding even if its last evaluation has no supported match: the analyst may need to review incomplete evidence. Fixed closure requires resolved status, a nonblank verification note, a recorded no-match and a fresh live stored-record no-match; accepted-risk closure requires an administrator. Neither missing nor unsupported evidence proves safety. The shared lock is deliberately conservative for this course prototype; M9 can measure its contention before any redesign. Performance and owner-only maintenance are outside this milestone.

## M9 implementation note (D08)

Physical design is evidence-driven: after a two-index experiment, keep only the product-first covering index for the matching access path. The EPSS candidate did not demonstrate a reliable benefit and is rejected from the migration. All integrity indexes and the M7 workflow locks remain. An indexed read-only version match does not quantify lock contention or transaction/write latency; these are separate possible future experiments. See [performance evaluation](m9_performance_evaluation.md).
