# VulnDesk — Design decisions (M1 baseline)

These are explicit proposed design contracts for review. The corresponding relational mapping and detailed functional-dependency analysis belong to M2; database enforcement and tests belong to M3 and later milestones. No SQL changes are included in M1.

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
| D10 | Deterministic provisional risk order: KEV membership in loaded snapshot (known member first), CVSS v3.1 descending with unknown last, latest EPSS descending unknown last, asset criticality descending, finding_id ascending. Label heuristic; filter current_match separately. Proposed internal SLA calendar days per priority: P1=7, P2=14, P3=30, P4=90; snapshot due date at creation, at UTC calendar date + SLA days. Distinct from external CISA deadlines. Policy may be reviewed in M2 before implementation. | RISK-01..04, TKT-01, DASH-01..03 |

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

## Outstanding work for M2

Confirm physical types, expression uniqueness constraints, nullable flags and normalized comparator; map all foreign keys/role constraints; document functional dependencies and BCNF exceptions; select enforcement strategy for cross-row and transactional conditions. D01/D02/D05/D07/D10 are proposed policy choices for this prototype, not independently established industry standards.
