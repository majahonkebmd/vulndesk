# VulnDesk — Conceptual data dictionary (M1)

One row below denotes an entity's attributes; identifiers and references are explicitly named. **Required** means not null in the intended schema; **optional** means null is permitted as described. Types indicate conceptual domains; exact SQL types, constraints, defaults and indexes are defined in M2/M3. All timestamps are timezone-aware; dates use calendar dates. PK = primary identifier, FK = reference, AK = alternate uniqueness rule.

## Catalog data (8 entities)

| Entity | Attributes and domains | Identifiers / references / rules |
| --- | --- | --- |
| vendor | vendor_id (positive integer, required); name (nonblank canonical text, required) | PK vendor_id; AK canonical name unique ignoring case. |
| product | product_id (integer, required); vendor_id (integer, required); name (nonblank canonical text, required) | PK product_id; FK vendor_id → vendor; AK (vendor_id, canonical name), unique ignoring case. |
| vulnerability | cve_id (text CVE-YYYY-NNNN or longer sequence, required); published_at, modified_at (timestamps, required); description (nonblank text, required); cvss_score (decimal 0–10, optional); cvss_vector (CVSS v3.1 text, optional) | PK cve_id. Score and vector sourced from consistent available metric; unknown remains null. Severity derived in view (Unknown; None=0; Low 0.1–3.9; Medium 4.0–6.9; High 7.0–8.9; Critical 9.0–10.0). |
| cwe | cwe_id (positive integer, required); name (nonblank text, required) | PK cwe_id; skip placeholders that are not real CWE IDs. |
| kev_entry | cve_id (CVE ID, required); date_added (date, required); due_date (CISA source date, optional); ransomware_use (boolean, optional) | PK/FK cve_id → vulnerability. Existence = membership in imported snapshot; true/false/unknown distinct; never treat source due_date as internal SLA. |
| vulnerability_cwe | cve_id (CVE ID, required); cwe_id (integer, required) | Composite PK (cve_id,cwe_id); FKs to vulnerability and cwe. |
| vuln_affected_product | affected_id (positive long integer, required); cve_id (CVE ID, required); product_id (integer, required); ver_from (numeric component vector, optional); from_inclusive (boolean, optional); ver_until (numeric component vector, optional); until_inclusive (boolean, optional) | PK affected_id; FKs cve_id → vulnerability, product_id → product; null-aware unique (cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive). Missing bound ⇔ inclusion flag absent. Ordered bounds or equal both-inclusive exact. Both absent only for explicit supported all-versions criterion. |
| epss_score | cve_id (CVE ID, required); score_date (date, required); epss (probability decimal 0–1, required); percentile (decimal 0–1, required) | Composite PK (cve_id,score_date); FK cve_id → vulnerability; latest = maximum available score_date, not necessarily today. |

## Operational data (7 entities)

| Entity | Attributes and domains | Identifiers / references / rules |
| --- | --- | --- |
| team | team_id (positive integer, required); name (nonblank text, required) | PK team_id; AK name ignoring case. |
| app_user | user_id (integer, required); username (3–30 ASCII letters/digits/underscore, required); email (valid text, optional); full_name (text, optional); password_hash (Argon2id text, required); team_id (integer, optional); role (pending/viewer/analyst/admin, required); is_active (boolean, required); failed_logins (nonnegative integer, required); locked_until (timestamp, optional); last_login_at (timestamp, optional); created_at (timestamp, required) | PK user_id; AK lower(username); email unique ignoring case when provided; FK team_id → team. Viewer/analyst exactly one team; pending/admin none. Password must never be stored as plaintext. |
| asset | asset_id (integer, required); team_id (integer, required); hostname (nonblank text, required); ip_address (host IPv4/IPv6, optional); environment (prod/staging/dev, required); criticality (integer 1–5, required, 5 highest); created_at (timestamp, required) | PK asset_id; FK team_id → team; AK (team_id,hostname ignoring case); hostname normalized but display meaningful. Do not permit implicit transfer to another team. |
| asset_software | asset_id (integer, required); product_id (integer, required); version_text (original nonblank text, required); installed_at (date, optional) | Composite PK (asset_id,product_id,version_text); FKs asset_id → asset, product_id → product. Supported numeric versions normalized per D01; version_norm is planned generated derived physical attribute, nullable if unsupported, not an independent conceptual fact. |
| finding | finding_id (long integer, required); asset_id (integer, required); cve_id (CVE ID, required); status (open/in_progress/fixed/accepted_risk, required); current_match (boolean, required); first_seen, last_seen, last_checked_at (timestamps, required) | PK finding_id; FKs asset_id → asset, cve_id → vulnerability; AK (asset_id,cve_id). first_seen ≤ last_seen ≤ last_checked_at; current_match refers only to most recent supported matching evaluation. |
| ticket | ticket_id (long integer, required); finding_id (long integer, required); created_by (integer user, required); assignee_id (integer user, optional); priority (1–4, required, 1 highest); status (open/claimed/in_progress/resolved/closed, required); due_date (internal calendar SLA snapshot, required); created_at (timestamp, required); closed_at (timestamp, optional); resolution (fixed/accepted_risk, optional) | PK ticket_id; FKs finding_id → finding, created_by/assignee_id → app_user; at most one ticket with status ≠ closed per finding. Open unassigned; other states require assignee. The assignee of non-closed assigned work must remain an eligible analyst; closed history may reference a subsequently inactive user. Closed iff closed_at and resolution present; history immutable. |
| ticket_event | event_id (long integer, required); ticket_id (long integer, required); actor_id (integer, optional only system); event_type (created/claimed/status_changed/reassigned/comment, required); old_status,new_status (ticket state, optional as applicable); old_assignee_id,new_assignee_id (integer users, optional as applicable); note (text, optional except required review/comments); created_at (timestamp, required) | PK event_id; FKs ticket_id → ticket, actor_id/old_assignee_id/new_assignee_id → app_user. At least one creation event per ticket, append-only. A claim/assignment has required new assignee; reassignment old/new differ. |

## Deletion and history matrix

| Operation | Allowed? / dependent action |
| --- | --- |
| Delete vendor/product | Controlled catalog maintenance only; restrict while referenced. |
| Delete vulnerability | Controlled maintenance only; restrict if findings reference it; unreferenced catalog-only KEV/CWE/EPSS/affected links can cascade. |
| Delete CWE | Restricted while classification links reference it. |
| Delete association/score/KEV row | Controlled catalog maintenance only; source manifest records snapshot. |
| Delete team | Admin only if no users/assets. |
| Delete app user | Admin only when no ticket creator/assignee/event actor/old/new assignee references and last-admin invariant preserved; otherwise deactivate; reassign non-closed work before eligibility changes. |
| Delete asset | Analyst own team/admin selected team only if no tickets reference its findings; cascade installed software and no-history findings atomically. |
| Delete installed software | Authorized inventory action; next match refresh reevaluates finding; never deletes ticket/audit history. |
| Delete finding independently | Not exposed as application action; only cascaded under approved no-history asset deletion. |
| Delete ticket or ticket_event | Not an ordinary application operation; restrict to preserve history. |

## Derived and policy values

| Value | Meaning |
| --- | --- |
| severity | Computed from CVSS v3.1 score; unknown if score absent. |
| version_norm | Deterministically derived numeric vector or NULL (unsupported). M2 evaluates physical normalization exception. |
| latest_epss | Latest available dated EPSS record by CVE, unknown if no record. |
| risk ordering | See D10; no separate stored numeric risk score in conceptual design. |
| ticket.due_date | Stored internal SLA snapshot, not continuously recomputed from priority. |
| overdue | Non-closed ticket with due_date before current UTC calendar date. |

The source schema draft was audited attribute by attribute. This dictionary reconciles omissions and records proposed changes; no claim of implemented constraints or BCNF is made until M2/M3.
