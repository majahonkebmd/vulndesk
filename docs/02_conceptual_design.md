# VulnDesk — Conceptual database design (M1)

## 1. Model overview

The model contains **15 entities/associative records**: eight public-catalog and seven operational. The conceptual model is an updated baseline derived from the proposal's Section 4 and supplied ER/SQL drafts. It does not claim the SQL is implemented; M2 maps this model to a logical schema, M3 creates PostgreSQL tables.

Authoritative diagram: [er_diagram.mermaid](er_diagram.mermaid). The following report-ready key-level figure summarizes the relationships (parallel user roles are grouped and labeled; the Mermaid and relationship table retain each role individually). See the [data dictionary](data_dictionary.md) for all attributes, domains and optionality.

![VulnDesk conceptual model, key-level relationship overview](er_diagram/overview.svg)

### Catalog (8)

| Entity | Meaning | Identifier |
| --- | --- | --- |
| vendor | Canonical software vendor | vendor_id |
| product | Vendor-specific software product | product_id |
| vulnerability | CVE record | cve_id |
| cwe | Weakness classification | cwe_id |
| vulnerability_cwe | CVE–CWE association | (cve_id, cwe_id) |
| kev_entry | Optional KEV membership/details | cve_id |
| vuln_affected_product | CVE–product supported applicability range | affected_id |
| epss_score | Dated EPSS probability/percentile | (cve_id, score_date) |

### Operations (7)

| Entity | Meaning | Identifier |
| --- | --- | --- |
| team | Tenant/group boundary | team_id |
| app_user | Application identity/role | user_id |
| asset | Team-owned fictional host | asset_id |
| asset_software | Installed product/version on an asset | (asset_id, product_id, version_text) |
| finding | Persistent potential asset–CVE exposure | finding_id |
| ticket | Remediation work item | ticket_id |
| ticket_event | Append-only audit fact | event_id |

## 2. Relationships, min/max participation and identifiers

Notation: `A per B` means how many records of A each B may reference. Identifying = foreign identifier participates in child's primary identifier; non-identifying = child's identifier is independent. All foreign keys below are mandatory unless their minimum is zero.

| Parent A | Child B / role | A per B | B per A | Identifying? | Reason |
| --- | --- | --- | --- | --- | --- |
| vendor | product | 1 | 0..N | No | Each product belongs to one vendor; vendor may have no products. |
| product | vuln_affected_product | 1 | 0..N | No | One product per applicability row; surrogate affected_id. |
| vulnerability | vuln_affected_product | 1 | 0..N | No | One CVE per applicability row; a CVE may have no supported ranges. |
| vulnerability | kev_entry | 1 | 0..1 | Yes | KEV uses same cve_id identifier. |
| vulnerability | vulnerability_cwe | 1 | 0..N | Yes | CVE contributes composite identifier. |
| cwe | vulnerability_cwe | 1 | 0..N | Yes | CWE contributes composite identifier. |
| vulnerability | epss_score | 1 | 0..N | Yes | CVE + score_date identifies score; date is partial identifier. |
| team | app_user / membership | 0..1 | 0..N | No | Pending/admin unteamed; viewer/analyst must have exactly one team. |
| team | asset | 1 | 0..N | No | Required tenant owner. |
| asset | asset_software | 1 | 0..N | Yes | Asset contributes composite key. |
| product | asset_software | 1 | 0..N | Yes | Product contributes composite key. |
| asset | finding | 1 | 0..N | No | Unique asset-CVE pair but finding_id surrogate identifies. |
| vulnerability | finding | 1 | 0..N | No | One CVE per finding. |
| finding | ticket | 1 | 0..N | No | Keep historical tickets; at most one non-closed. |
| app_user | ticket / created_by | 1 | 0..N | No | Creator required, verified and retained. |
| app_user | ticket / assignee_id | 0..1 | 0..N | No | Unassigned open ticket; otherwise eligible analyst. |
| ticket | ticket_event | 1 | 1..N | No | Mandatory parent; event has independent event_id. Creation atomically posts first event. |
| app_user | ticket_event / actor_id | 0..1 | 0..N | No | Verified user required for user actions; null only authorized system event. |
| app_user | ticket_event / old_assignee_id | 0..1 | 0..N | No | Optional previous assignee, for assignment events. |
| app_user | ticket_event / new_assignee_id | 0..1 | 0..N | No | Optional new assignee, required for assignment events. |

## 3. Relationship types and meaning

- **1:N:** vendor/product, team/asset, finding/ticket, ticket/event. A ticket event is existence-dependent on its ticket but **non-identifying** because event_id alone identifies it.
- **Optional 1:1:** vulnerability/kev_entry; KEV record cannot exist without a CVE and each CVE may lack a KEV record.
- **M:N:** CVE/CWE via vulnerability_cwe; CVE/product via vuln_affected_product (possibly multiple ranges per pair); asset/product via asset_software (multiple versions possible); asset/CVE via finding (unique pair, with workflow properties).
- **Identifying records:** vulnerability_cwe and asset_software are associative records whose identifiers include both parents; epss_score uses CVE plus the score date partial identifier; kev_entry shares the CVE identifier. Distinguish these from ordinary existence-dependent surrogate-key rows.
- **Optional roles:** membership, ticket assignee and audit actor/assignee-reference roles are distinct edges. The table and Mermaid labels identify roles even when the same parent entity is used multiple times.
- **Conditional constraints:** viewer and analyst membership is mandatory; no pending/admin membership; exactly one active analyst assignee where workflow requires; active ticket uniqueness; ticket minimum event count enforced in the creator transaction; same-team assignment and authorization. These are not fully expressible as simple ER cardinalities.

## 4. Reconciliation with supplied draft SQL and ER

The original draft files remain unchanged in the supplied source materials. The repository SQL placeholders are untouched. The following changes are conceptual decisions, not newly executed tables.

| Item | Draft behavior or omission | M1 design correction |
| --- | --- | --- |
| Team/user | ER required a team, SQL allows nullable team_id and even team-assigned pending/admin | 0..1 membership; exactly one viewer/analyst, none pending/admin |
| Ticket/event | ER showed identifying line and zero events, event_id is PK | Non-identifying mandatory parent; every successfully created ticket has at least one event |
| User fields | ER omitted full_name, last_login_at, created_at | Include them as in draft SQL |
| Asset/software fields | ER omitted asset.created_at and installed_at | Include both; normalized vector is derived physical attribute deferred to M2 |
| Ticket/event fields | ER omitted ticket.created_at and event.note | Include both |
| Affected range | Only inclusive lower/exclusive upper | Add from_inclusive/until_inclusive; exact and bounded cases represented without silently altering semantics |
| KEV | ransomware_use defaulted false | Nullable flag, unknown distinct from false |
| Finding | No current-match indicator or evaluation timestamp | Add current_match and last_checked_at; preserve status, first_seen and last_seen |
| Ticket | No stored closed outcome | Add resolution (fixed/accepted_risk, closed only); audit note separately |
| Event | No explicit old/new assignment identifiers | Add nullable old_assignee_id/new_assignee_id references to record reassignment |
| Alternate keys | Some were not marked explicitly in ER | Document vendor/product, team/hostname, affected bounds, finding uniqueness and conditional active-ticket rule in dictionary |
| Initialization | Draft SQL drops tables on rerun | M3 separates explicit fresh initialization and deliberate disposable reset |
| Normalization | Draft stated universal BCNF | Defer rigorous FD analysis including derived version_norm to M2 |

## 5. Information and workflow boundaries

Public CVE/weakness/product/KEV/EPSS facts are imported with source/date manifest and read by permitted users. Fictional inventory is team-owned. Matching creates persistent findings (one per asset-CVE); ticket status evolves with verified user actions, and ticket events are mandatory historical facts. Dashboard queries aggregate at asset, finding or ticket grain rather than raw join-row counts.

Conceptual attributes capture data meaning, not UI state or implementation-only indexes. Severity and normalized installed versions are derivable; severity will be a view; M2 decides exact physical representation and documents derived version_norm. User identity, role and team are verified by trusted backend; database controls and cross-row rules are implemented in M3/M5/M7.

## 6. Sources and review gate

- National Dong Hwa University, Database Systems Term Project Guide, slides 2–4 (individual project, registration/login/error detection, CRUD, lifecycle and deliverables).
- Database Systems Lecture 07, Entity-Relationship Model (entities, attributes, cardinality, weak entities and identifying relationships).
- Supplied VulnDesk project proposal, Sections 2–5, implementation plan M1/M2, original 01_requirements.md, er_diagram.mermaid, design_notes.md and 001_tables.sql.

M1 validates requirements, roles, identifiers, participation, attribute definitions and traceability. M2 must map these decisions to actual schema constraints and functional dependencies; M3 and later milestones implement and verify runtime behavior.
