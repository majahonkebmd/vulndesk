# VulnDesk — ER-to-relational schema mapping (M2)

**Baseline:** [M1 conceptual design](02_conceptual_design.md), [data dictionary](data_dictionary.md), [requirements](01_requirements.md), and [decisions](decisions.md).  
**Course basis:** NDHU Database Systems Lecture 09, ER-to-Relational Mapping; Lectures 10–11, relational design and normalization.

This is the target relational design for PostgreSQL 16, not an executed database migration. It preserves all **15 base relations (8 public-catalog + 7 operational)**. [schema_contract.json](schema_contract.json) is the detailed machine-readable contract of columns, SQL types, nullability, FK actions, keys, row rules, and cross-row rules. M3 implements and verifies core SQL against this contract; M5/M7 add restricted access and workflow enforcement.

## 1. Apply the seven ER mapping steps

| Step taught in Lecture 09 | Rule applied | VulnDesk mapping |
| --- | --- | --- |
| 1. Regular entity | Create a relation with simple attributes; select a candidate key as PK. | vendor, product, vulnerability, cwe, team, app_user, asset, finding, ticket, ticket_event; surrogate-key affected-product association also keeps independent affected_id. |
| 2. Weak/dependent identity | Include identifying owner's PK as FK and, where applicable, partial identifier. | epss_score: (cve_id, score_date); kev_entry shares cve_id. ticket_event is existence-dependent but independently identified, so ticket_id is not part of PK. |
| 3. 1:1 relationship | Put FK on dependent/optional side; enforce uniqueness. | kev_entry.cve_id is both PK and FK to vulnerability. CVE may lack KEV entry. |
| 4. 1:N relationship | Add parent's PK as FK in N-side relation. | vendor→product, team→asset/user, CVE→affected/EPSS, product→affected/software, asset→software/finding, CVE→finding, finding→ticket, ticket→event, user→ticket creator/assignee and event actor/assignment roles. Nullable membership/assignee FKs preserve optional participation. |
| 5. M:N relationship | Introduce an association relation with both parent identifiers; include relationship attributes and natural uniqueness. | vulnerability_cwe, asset_software, vuln_affected_product, finding. Surrogate PKs on the latter two do not replace their alternate identity/uniqueness rules. |
| 6. Multivalued attribute | Represent independently repeating facts in separate rows/relations. | CVE CWE links, EPSS snapshots, affected intervals and installed versions are separate rows, not repeated numbered fields. A numeric version sequence is a single version-domain value; its physical vector is not an independent multivalued association. |
| 7. N-ary relationship | Represent n-way relationships with FKs and appropriate key. | No unsplit n-ary entity is required; installed software is a binary asset–product association with version discriminator. Ticket roles reference the same user relation separately. |

## 2. Relational schemas and primary identifiers

Notation: **PK** identifies the row; **FK** references a parent; AK = alternate whole-relation candidate key; ? = nullable; G = generated; ID = server identity. All other attributes are required. Type names below are PostgreSQL physical targets. Defaults and named rules are in the contract. Identities are required positive server-generated values; keys/parent IDs are not freely changed.

| Relation | Physical columns (type; optional ?; ID/G) | Primary key | Alternate candidate keys |
| --- | --- | --- | --- |
| **vendor** | `vendor_id` integer ID, `name` text | (vendor_id) | (name) |
| **product** | `product_id` integer ID, `vendor_id` integer, `name` text | (product_id) | (vendor_id, name) |
| **vulnerability** | `cve_id` text, `published_at` timestamptz, `modified_at` timestamptz, `description` text, `cvss_score` numeric(3,1)?, `cvss_vector` text? | (cve_id) | — |
| **cwe** | `cwe_id` integer, `name` text | (cwe_id) | — |
| **kev_entry** | `cve_id` text, `date_added` date, `due_date` date?, `ransomware_use` boolean? | (cve_id) | — |
| **vulnerability_cwe** | `cve_id` text, `cwe_id` integer | (cve_id, cwe_id) | — |
| **vuln_affected_product** | `affected_id` bigint ID, `cve_id` text, `product_id` integer, `ver_from` bigint[]?, `from_inclusive` boolean?, `ver_until` bigint[]?, `until_inclusive` boolean? | (affected_id) | — |
| **epss_score** | `cve_id` text, `score_date` date, `epss` numeric, `percentile` numeric | (cve_id, score_date) | — |
| **team** | `team_id` integer ID, `name` text | (team_id) | (name) |
| **app_user** | `user_id` integer ID, `username` text, `email` text?, `full_name` text?, `password_hash` text, `team_id` integer?, `role` text, `is_active` boolean, `failed_logins` smallint, `locked_until` timestamptz?, `last_login_at` timestamptz?, `created_at` timestamptz | (user_id) | (username) |
| **asset** | `asset_id` integer ID, `team_id` integer, `hostname` text, `ip_address` inet?, `environment` text, `criticality` smallint, `created_at` timestamptz | (asset_id) | (team_id, hostname) |
| **asset_software** | `asset_id` integer, `product_id` integer, `version_text` text, `installed_at` date?, `version_norm` bigint[]? G | (asset_id, product_id, version_text) | — |
| **finding** | `finding_id` bigint ID, `asset_id` integer, `cve_id` text, `status` text, `current_match` boolean, `first_seen` timestamptz, `last_seen` timestamptz, `last_checked_at` timestamptz | (finding_id) | (asset_id, cve_id) |
| **ticket** | `ticket_id` bigint ID, `finding_id` bigint, `created_by` integer, `assignee_id` integer?, `priority` smallint, `status` text, `due_date` date, `created_at` timestamptz, `closed_at` timestamptz?, `resolution` text? | (ticket_id) | — |
| **ticket_event** | `event_id` bigint ID, `ticket_id` bigint, `actor_id` integer?, `event_type` text, `old_status` text?, `new_status` text?, `old_assignee_id` integer?, `new_assignee_id` integer?, `note` text?, `created_at` timestamptz | (event_id) | — |

## 3. Foreign-key mapping and deletion policy

All FKs target parent PKs. A nullable FK means optional participation. All ON UPDATE actions are RESTRICT; key updates are not part of application CRUD. RESTRICT prevents deletion of referenced rows. A cascade is allowed only where explicitly stated, and never erases ticket/audit history.

| Child column | Parent identifier | Required? | ON DELETE |
| --- | --- | --- | --- |
| `product.vendor_id` | `vendor.vendor_id` | Required | RESTRICT |
| `kev_entry.cve_id` | `vulnerability.cve_id` | Required | CASCADE |
| `vulnerability_cwe.cve_id` | `vulnerability.cve_id` | Required | CASCADE |
| `vulnerability_cwe.cwe_id` | `cwe.cwe_id` | Required | RESTRICT |
| `vuln_affected_product.cve_id` | `vulnerability.cve_id` | Required | CASCADE |
| `vuln_affected_product.product_id` | `product.product_id` | Required | RESTRICT |
| `epss_score.cve_id` | `vulnerability.cve_id` | Required | CASCADE |
| `app_user.team_id` | `team.team_id` | Optional | RESTRICT |
| `asset.team_id` | `team.team_id` | Required | RESTRICT |
| `asset_software.asset_id` | `asset.asset_id` | Required | CASCADE |
| `asset_software.product_id` | `product.product_id` | Required | RESTRICT |
| `finding.asset_id` | `asset.asset_id` | Required | CASCADE |
| `finding.cve_id` | `vulnerability.cve_id` | Required | RESTRICT |
| `ticket.finding_id` | `finding.finding_id` | Required | RESTRICT |
| `ticket.created_by` | `app_user.user_id` | Required | RESTRICT |
| `ticket.assignee_id` | `app_user.user_id` | Optional | RESTRICT |
| `ticket_event.ticket_id` | `ticket.ticket_id` | Required | RESTRICT |
| `ticket_event.actor_id` | `app_user.user_id` | Optional | RESTRICT |
| `ticket_event.old_assignee_id` | `app_user.user_id` | Optional | RESTRICT |
| `ticket_event.new_assignee_id` | `app_user.user_id` | Optional | RESTRICT |

## 4. Unique rules and row constraints

PK implies uniqueness and NOT NULL. The following are additional rules, not all whole-relation candidate keys. SQL expressions here are design contracts; executable DDL belongs to M3. Named rules map to user-facing validation and SQLSTATE handling.

| Relation | Extra uniqueness / enforcement |
| --- | --- |
| vendor | `vendor_name_ci`: unique (lower(name)) |
| product | `product_vendor_name_ci`: unique (vendor_id, lower(name)) |
| vuln_affected_product | `affected_range_identity`: unique_nulls_not_distinct (cve_id, product_id, ver_from, from_inclusive, ver_until, until_inclusive) |
| team | `team_name_ci`: unique (lower(name)) |
| app_user | `app_user_username_ci`: unique (lower(username COLLATE "C")); `app_user_email_ci`: unique_nonnull (lower(email)) |
| asset | `asset_team_hostname_ci`: unique (team_id, lower(hostname)) |
| finding | `finding_asset_cve`: unique (asset_id, cve_id) |
| ticket | `one_active_ticket_per_finding`: partial_unique (finding_id WHERE status <> 'closed') |

### Row/domain checks

| Relation | Required checks |
| --- | --- |
| vendor | `vendor_name_present`: name = btrim(name) AND name <> '' |
| product | `product_name_present`: name = btrim(name) AND name <> '' |
| vulnerability | `cve_id_format`: cve_id matches ^CVE-[0-9]{4}-[0-9]{4,}$; `cve_dates`: modified_at >= published_at; `cve_description_present`: btrim(description) <> ''; `cvss_score_domain`: cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10; `cvss_vector_score_presence`: cvss_vector IS NULL OR cvss_score IS NOT NULL; if present, vector is valid CVSS v3.1 base vector |
| cwe | `cwe_id_positive`: cwe_id > 0; `cwe_name_present`: btrim(name) <> '' |
| kev_entry | `kev_due_date_order`: due_date IS NULL OR due_date >= date_added |
| vuln_affected_product | `affected_lower_presence`: (ver_from IS NULL) = (from_inclusive IS NULL); `affected_upper_presence`: (ver_until IS NULL) = (until_inclusive IS NULL); `affected_canonical_bounds`: Each non-null bound is a one-dimensional canonical version vector, no NULL elements, length 1..8, components 0..999999999999999, one-based subscript, no trailing zero except singleton zero.; `affected_range_order`: ver_from IS NULL OR ver_until IS NULL OR ver_from < ver_until OR (ver_from = ver_until AND from_inclusive AND until_inclusive) |
| epss_score | `epss_probability`: epss BETWEEN 0 AND 1; `epss_percentile`: percentile BETWEEN 0 AND 1 |
| team | `team_name_present`: name = btrim(name) AND name <> '' |
| app_user | `username_format`: username matches ^[A-Za-z0-9_]{3,30}$; `email_format`: email IS NULL OR (email = btrim(email) AND email matches a nonblank local@domain pattern); `password_hash_present`: nonblank Argon2id encoded hash; never plaintext; `role_domain`: role IN ('pending','viewer','analyst','admin'); `role_team_membership`: (role IN ('viewer','analyst')) = (team_id IS NOT NULL); `failed_logins_domain`: failed_logins >= 0 |
| asset | `hostname_present`: hostname = btrim(hostname) AND hostname <> ''; `ip_host_address`: ip_address IS NULL OR masklen(ip_address) = CASE family(ip_address) WHEN 4 THEN 32 ELSE 128 END; `asset_environment`: environment IN ('prod','staging','dev'); `asset_criticality`: criticality BETWEEN 1 AND 5 |
| asset_software | `software_version_present`: btrim(version_text) <> '' |
| finding | `finding_status`: status IN ('open','in_progress','fixed','accepted_risk'); `finding_time_order`: first_seen <= last_seen AND last_seen <= last_checked_at |
| ticket | `ticket_priority`: priority BETWEEN 1 AND 4; `ticket_status`: status IN ('open','claimed','in_progress','resolved','closed'); `ticket_assignee_state`: (status = 'open') = (assignee_id IS NULL); `ticket_closed_time`: (status = 'closed') = (closed_at IS NOT NULL); `ticket_closed_resolution`: (status = 'closed') = (resolution IS NOT NULL); resolution IS NULL OR resolution IN ('fixed','accepted_risk'); `ticket_time_order`: closed_at IS NULL OR closed_at >= created_at; `ticket_due_date`: due_date >= UTC calendar date of created_at |
| ticket_event | `event_type`: event_type IN ('created','claimed','status_changed','reassigned','comment'); `event_old_new_status`: old_status/new_status NULL or valid ticket state; event payload shapes defined in mapping; `event_note`: note NULL or nonblank; required for comments and lifecycle review/reason where applicable |

### SQL semantics and canonical identities

- Store trimmed nonblank canonical vendor/product and team/hostname names. Enforce case-insensitive uniqueness using unique expression indexes on lower(name), (vendor_id, lower(name)), lower(team.name) and (team_id, lower(hostname)); case-equivalent raw strings cannot coexist, so the raw non-null attribute sets also satisfy alternate key uniqueness. Use a consistent DB locale/collation; this project does not promise full Unicode case-fold equivalence across locales.
- Username is an ASCII domain, unique on lower(username COLLATE "C"). Optional supplied email is unique on lower(email) only for non-null values (ordinary PostgreSQL unique index permits multiple nulls). A NULL email is not an identifier.
- Use **UNIQUE NULLS NOT DISTINCT** for the six columns of the normalized affected criterion, so duplicate open-ended cases cannot bypass uniqueness. It is a null-aware SQL uniqueness rule; affected_id is the unconditional classical key.
- Use a partial unique index on ticket(finding_id) WHERE status <> 'closed'. It permits multiple closed historical tickets while preventing two active ones.
- A CHECK may accept UNKNOWN for null inputs: required fields also use NOT NULL, and paired optional fields use explicit NULL equality predicates. For a closed ticket, both closed_at and resolution must be present independently; for a non-closed ticket both must be absent.
- SQLSTATE 23505, 23514, 23503, 23502 map to safe errors; rollback the entire failing logical operation. Do not expose another team's record existence through error detail.

## 5. Supported version semantics (D01–D02)

M3 defines an immutable, strict parser **before** the generated column/table that uses it.

1. Accept full-string ASCII numeric dot notation: 1–8 components, each 1–15 digits (no spaces or suffixes, no signs). Preserve raw version_text for display and identity. Unsupported nonblank values remain valid inventory facts with version_norm = NULL.
2. Parse each component as bigint, removing leading zero by conversion; trim trailing numeric zero components, retaining singleton zero. Construct a one-dimensional, one-based array. Examples: 2.04.051 → [2,4,51], 1.0.0 → [1], 0.0 → [0]; 2.4.51-beta → unsupported.
3. Compare canonical vectors lexicographically, numeric component-by-component. Because components are nonnegative and trailing zeros are removed, omitted final zero components do not change equality or relative order. PostgreSQL compares equal arrays by dimensional metadata; ensure the canonical construction is one-based, 1D and nonempty with no NULL elements.
4. Each supported interval has optional lower / upper bound and inclusion flags. Missing bound iff its inclusion flag is NULL. Equal finite endpoints valid only when both inclusive (exact). Inverted ranges impossible. Both missing bounds mean all versions only when explicitly supported by the original source.
5. Matching predicate for a supported normalized version v, after joining the same product: 

```sql
-- Predicate sketch; not an M2 migration.
v IS NOT NULL
AND (ver_from IS NULL OR v > ver_from OR (from_inclusive AND v = ver_from))
AND (ver_until IS NULL OR v < ver_until OR (until_inclusive AND v = ver_until))
```

A version with unknown/unsupported semantics never matches automatically. In M4 parse only demonstrably supported source conditions; preserve exact/inclusive/exclusive bounds. Skip ambiguous vendor/platform mappings, negated or unsupported compound configurations with reason counts and manifest. No guess about unlisted applications. A false current_match means no supported match was obtained; it is not a declaration of remediation or safety.

## 6. Cross-row integrity and transaction contracts

| Rule | Enforcement and planned stage |
| --- | --- |
| At least one event for a successfully created ticket | M7 controlled ticket-create operation inserts ticket and required created event within one transaction; ordinary service role cannot bypass. FK alone cannot enforce child minimum. |
| Team isolation | M5 verified request identity, role/team mapping and default-deny RLS on team→asset→software/finding→ticket→event paths; admin explicit scope. Catalog read only for authenticated permitted roles: pending denied. |
| User eligibility / last active admin | M5 role approval/update lock and check current active roles; serialize last-admin decisions; user referenced by historical records cannot be deleted. Reassign all non-closed work before eligibility changes. |
| Asset deletion safeguard | M3 asset→software/finding CASCADE; any finding referenced by ticket RESTRICT; transaction rollback protects all children. |
| Match refresh | M7 authorized team lock and set-based join/upsert; deduplicate asset-CVE; single evaluation timestamp; update existing finding status only on documented re-exposure. |
| One active ticket and atomic claim | M3 partial unique index; M7 conditional UPDATE only on open/unassigned ticket at authorized team, with verified eligible analyst. Check affected row count = 1. Losing request returns conflict. |
| Ticket transitions and audit history | M7 controlled functions/triggers: validate previous state, actor role, assignee, team, review note and current-match condition; commit state, finding status and event together. Block direct audit mutation. |
| Close review | M7 fixed requires explicit verification, current_match=false from a fresh refresh/review; absence of supported data alone is not evidence. Accepted risk needs explicit admin decision. |
| Catalog integrity | M4 trusted importer handles canonicalization, unsupported ranges, unknown scores, source metadata and checksums; app role never writes public data. |

### Concurrency ordering

M5/M7 use a consistent transaction lock policy: serialize global admin eligibility changes before other locks when required; lock participating active user rows in ascending user_id (verified actor and any proposed assignee), then affected team rows in ascending team_id, then target finding and ticket rows as needed. Re-read eligibility and state after acquiring locks. Inventory changes, refreshes and ticket workflows take the same selected-team lock; this deliberately favors correctness over maximum parallelism for the course prototype. Independent teams remain able to operate independently except global administrative operations. Claim still uses the conditional UPDATE and checks the row count. Retry or report conflict on concurrent stale state; no unconditional overwrite.

### Event shape (event_type / payload)

| Event | Required values; other state/assignment fields NULL unless relevant |
| --- | --- |
| created | actor_id, new_status=open; old_status NULL; no assignee |
| claimed (self-claim or admin assignment) | actor_id, old_status=open, new_status=claimed, new_assignee_id; old_assignee_id NULL |
| status_changed | actor_id, old_status and new_status according to D07; note required for resolve, return-for-work and close |
| reassigned | actor_id, old_assignee_id and new_assignee_id distinct and present; ticket state unchanged (no status fields required) |
| comment | actor_id and nonblank note; no state/assignee change |

actor_id NULL is reserved only for deliberately authorized system maintenance, not unauthenticated requests. All current user workflows require non-null actor. Historical data is immutable for ordinary users; actor and all assignee FKs are RESTRICT. Ordering uses created_at,event_id.

### Auth and RLS boundary (D09)

Private application connection uses restricted non-owner role, no superuser/BYPASSRLS and no end-user DB credentials. Backend derives authenticated user_id from verified session and reads role/team/status, never from request form values. Set transaction-local identity/context under verified server route, default deny absent/invalid context; end transaction clears context before re-use. Restricted role must not bypass policies through ordinary views or direct grants; use security-invoker views where necessary, secured narrowly scoped routines, fixed search_path, revoke unnecessary PUBLIC execute, and no TRUNCATE permissions. Database policy tests in M5 include cross-team reads/writes and stale context.

## 7. SQL query contracts (planned, not executed)

| Query | Input / scope | Key SQL operations | Output and safeguards |
| --- | --- | --- | --- |
| Asset inventory & search | Verified team; filtered hostname/IP/environment/criticality/product | asset JOIN asset_software/product (use EXISTS for product filters), WHERE, pagination | One row per asset; deterministic asset_id tie; no duplicate count or other-team rows |
| CVE catalog/search | Permitted user; filters/search | vulnerability, KEV optional, EXISTS product links; LEFT JOIN latest EPSS | One row per CVE; unknown shown; deterministic order, detail returns all CWE/range facts |
| Latest EPSS | cve_id; snapshot date | MAX(score_date) within CVE or deterministic DISTINCT ON | One latest row per CVE; absent row means unknown; not today's score by assumption |
| Refresh findings | Authorized team_id; fixed evaluation timestamp | asset_software JOIN asset JOIN affected; canonical predicate; DISTINCT asset_id,cve_id; upsert with unique (asset_id,cve_id) | Atomic preservation of old history; current_match/last_seen/last_checked_at rules; no duplicate finding |
| Risk ranking | Team scope, filter current_match | finding JOIN asset/vulnerability; left join KEV/latest EPSS | Sort KEV snapshot member DESC, CVSS DESC NULLS LAST, EPSS DESC NULLS LAST, asset criticality DESC, finding_id ASC. Not measured compromise probability. |
| Ticket create/claim/transition | Verified actor and selected ticket/finding | Lock/re-check; insert or conditional update; append event in transaction | One active ticket, one claim winner; state/history consistent; SLA snapshot UTC date + days 7/14/30/90 for P1/P2/P3/P4 |
| Dashboard | Authorized team | Grouped counts at finding/ticket grain; correlated or grouped joins | Counts by severity incl unknown; top current matches; overdue non-closed using internal SLA date, not CISA due_date |

Parameterize every user-controlled value. Dynamic ordering/filter fields must come from finite server-side allowlist, not raw SQL strings. Query plans and timing measured later (M9).

## 8. M3 DDL implementation order

M3 retains the repository's original placeholder filenames (rather than renumbering historical paths). The explicit runner `python -m scripts.migrate` applies the following SQL, in a transaction, recording hashes in a separate metadata schema:

1. `001_initial_schema.sql`: version parser, canonical-vector validator, range matcher, vendor and product.
2. `002_users_and_roles.sql`: team and app_user. Restricted database roles/RLS remain M5.
3. `003_vulnerability_data.sql`: vulnerability, CWE, KEV, classification, affected product, EPSS.
4. `004_findings_and_assets.sql`: asset, software, finding, ticket, ticket event.
5. `005_indexes_and_constraints.sql`: candidate-identity indexes, null-aware range uniqueness, and partial active-ticket integrity index. Preserve these even in benchmark baseline.
6. `007_read_views.sql`: initial severity and latest EPSS views. `006_seed_support.sql` was a placeholder and remains unused. M7 extends risk/read models and implements transactional functions; M9 introduces performance-only indexes.

M4 appends `008_seed_metadata.sql` for the technical import ledger; it leaves 006 unused rather than modifying the applied migration prefix. The runner is explicit and non-destructive, never runs on ordinary startup, and rejects an unexpected migration history or changed applied checksum. See [M3 implementation and verification](m3_schema.md). No ordinary DROP TABLE CASCADE or automatic reset.

## References

- NDHU Database Systems Lecture 09: ER-to-Relational Mapping (seven steps); Lectures 10/11: Relational Database Design.
- [PostgreSQL 16 — constraints](https://www.postgresql.org/docs/16/ddl-constraints.html), [array operators](https://www.postgresql.org/docs/16/functions-array.html), [generated columns](https://www.postgresql.org/docs/16/ddl-generated-columns.html), [unique indexes](https://www.postgresql.org/docs/16/indexes-unique.html), [row security policies](https://www.postgresql.org/docs/16/ddl-rowsecurity.html).
