# VulnDesk — Functional dependencies and normalization (M2)

**Scope:** All 15 logical relations and the proposed physical schema. See [schema mapping](03_schema_mapping.md) and [schema contract](schema_contract.json). This is design-time analysis, not a claim that PostgreSQL tables or their constraints have been executed.

## 1. Method and assumptions

For relation R and functional dependencies F, X → Y means rows agreeing on X must agree on Y in every legal relation state. X+ is the closure under F. X is a superkey if X+ contains every attribute of R; it is a candidate key (CK) if no proper subset is a superkey. A prime attribute is a member of any candidate key.

- **1NF:** each logical attribute has one value from its defined domain; no repeating column groups or relation-valued fields.
- **2NF:** 1NF and no non-prime attribute depends on a proper subset of any candidate key.
- **3NF:** 2NF; for every nontrivial FD X → A, either X is a superkey or A is prime.
- **BCNF:** for every nontrivial FD X → Y, X is a superkey.

Analyze facts and declared semantic dependencies, not accidental patterns in a small fixture. Foreign keys are inter-relation inclusion constraints, not by themselves intra-relation FDs. Conditional uniqueness and optional SQL NULLs require care: classical candidate-key attributes must identify all rows with actual values. We analyze the logical total value domains and explicit whole-relation FDs, then discuss conditional/physical exceptions. "BCNF under stated global FDs" is not a proof about all possible business policies.

Each key-to-remaining-attributes shorthand below stands for individual singleton-right-side FDs. A candidate key that is case-insensitive at enforcement implies uniqueness of its raw non-null value, so we can use raw name/username as the attribute in the FD model. Case-folded expressions are not separately stored attributes.

## 2. Per-relation functional dependencies and keys

| Relation | Whole-relation CK(s) | Nontrivial global FDs (key → remaining named attributes where present) |
| --- | --- | --- |
| vendor | vendor_id; name | vendor_id → name; name → vendor_id |
| product | product_id; (vendor_id,name) | product_id → vendor_id,name; vendor_id,name → product_id |
| vulnerability | cve_id | cve_id → published_at,modified_at,description,cvss_score,cvss_vector (conditional vector dependency below) |
| cwe | cwe_id | cwe_id → name |
| kev_entry | cve_id | cve_id → date_added,due_date,ransomware_use |
| vulnerability_cwe | (cve_id,cwe_id) | No nontrivial FD over proper subsets; composite identifier only |
| vuln_affected_product | affected_id | affected_id → cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive. Null-aware range uniqueness is additionally enforced; see below |
| epss_score | (cve_id,score_date) | cve_id,score_date → epss,percentile |
| team | team_id; name | team_id → name; name → team_id |
| app_user | user_id; username | user_id → username,email,full_name,password_hash,team_id,role,is_active,failed_logins,locked_until,last_login_at,created_at; username → user_id (and remaining by closure) |
| asset | asset_id; (team_id,hostname) | asset_id → team_id,hostname,ip_address,environment,criticality,created_at; team_id,hostname → asset_id (and remaining by closure) |
| asset_software logical | (asset_id,product_id,version_text) | asset_id,product_id,version_text → installed_at |
| finding | finding_id; (asset_id,cve_id) | finding_id → asset_id,cve_id,status,current_match,first_seen,last_seen,last_checked_at; asset_id,cve_id → finding_id (and remaining by closure) |
| ticket | ticket_id | ticket_id → finding_id,created_by,assignee_id,priority,status,due_date,created_at,closed_at,resolution; fixed-policy conditional dependency below |
| ticket_event | event_id | event_id → ticket_id,actor_id,event_type,old_status,new_status,old_assignee_id,new_assignee_id,note,created_at |

**Additional physical FD:** asset_software.version_text → version_norm (canonical parser result or explicit unsupported marker), a partial dependency on the sole composite key. The full physical key still determines all attributes.

### Alternate/conditional uniqueness is not always a full candidate key

- Affected criterion tuple (cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive) is SQL-unique treating NULL markers as equal. In a null-free abstract model with explicit unbounded tagged values this semantic criterion tuple can be considered an alternate identity; in the chosen nullable physical design affected_id is the unconditional classical CK. Do not treat an ordinary UNIQUE index with nullable fields as a PK.
- For non-null email rows, normalized email identifies user_id; absent emails are allowed to repeat. Email is a **conditional** determinant, not a full CK of app_user.
- When status ≠ closed, finding_id identifies a ticket within the active subset. Across all historical tickets finding_id is not a CK.
- A CVE may have multiple affected rows and KEV unknowns; cve_id alone does not determine product, range, CWE or score across the independent association/time-series relations.
- Conditional row constraints (e.g., open ticket is unassigned, closed ticket has resolution and timestamp, role controls team optionality) restrict admissible tuples but do not assert a general FD to a particular team, assignee, actual time or resolution.

## 3. Normal-form assessment by relation

Here, **Yes** is under the declared global logical FDs and semantic single-value attribute domains. Cells with * are qualified by the physical/conditional analysis in Section 4.

| Relation | 1NF | 2NF | 3NF | BCNF | Justification |
| --- | --- | --- | --- | --- | --- |
| vendor | Yes | Yes | Yes | Yes | Both identifiers are single-attribute keys; no non-key determinant. |
| product | Yes | Yes | Yes | Yes | Each (vendor_id,name) identifies product; neither alone determines product_id; no vendor name duplication. |
| vulnerability | Yes | Yes | Yes* | Yes* | All global facts attached to cve_id; vector→base score redundancy when vector present. |
| cwe | Yes | Yes | Yes | Yes | name depends on cwe_id; no repeat fields. |
| kev_entry | Yes | Yes | Yes | Yes | Shared single-attribute PK identifies optional source facts; source date distinct from SLA. |
| vulnerability_cwe | Yes | Yes | Yes | Yes | Association consists solely of composite PK; no remaining nonprime attributes. |
| vuln_affected_product | Yes* | Yes | Yes | Yes | One scalar semantic range per row (vector domain); surrogate key, null-aware alternate identity, no other global determinant. |
| epss_score | Yes | Yes | Yes | Yes | Probability/percentile depend on both CVE and score date; neither component alone determines them. |
| team | Yes | Yes | Yes | Yes | Independent team facts; both team identifiers are keys. |
| app_user | Yes | Yes | Yes | Yes | user_id and username are keys; email uniqueness is conditional; no team name or other team's attributes stored here. |
| asset | Yes | Yes | Yes | Yes | Asset facts depend on asset_id or team_id+hostname; criticality/env not determined by team. |
| asset_software logical | Yes | Yes | Yes | Yes | installed_at depends on all three components; version is a single semantic value; no normalized copy. |
| finding | Yes | Yes | Yes | Yes | Asset-CVE pair and surrogate are keys; workflow/matching state attached to the unique finding. |
| ticket | Yes | Yes | Yes* | Yes* | ticket_id identifies work/history; active uniqueness conditional; SLA snapshot analyzed under fixed policy below. |
| ticket_event | Yes | Yes | Yes | Yes | event_id identifies each historical fact; no duplicated user personal data and no ticket status overwrite masquerading as audit. |

### Key closures (demonstration)

1. product: {vendor_id,name}+ = {vendor_id,name,product_id}; neither {vendor_id}+ nor {name}+ covers all. {product_id}+ also covers R. Both are candidate keys.
2. epss_score: {cve_id,score_date}+ = {cve_id,score_date,epss,percentile}; each singleton closure is just itself. Both key components are needed. No partial dependency.
3. finding: {asset_id,cve_id}+ includes finding_id, then full row. Neither component alone is a key. finding_id+ is full relation; current_match/status belong to the finding, not solely an asset or a CVE.
4. asset_software (physical): {version_text}+ = {version_text,version_norm}, not entire R. {asset_id,product_id,version_text}+ = complete R. version_text is a proper subset of the key and version_norm is non-prime. This is a partial dependency, violating 2NF; hence also 3NF and BCNF even though PostgreSQL keeps the generated attribute consistent.

The [offline checker](../scripts/validate_m2.py) enumerates closures and minimal candidate keys for each declared whole-relation FD set. It also separately evaluates conditional vector and fixed-SLA scenarios rather than pretending they are unconditional keys.

## 4. Physical and conditional exceptions (documented, not hidden)

### 4.1 Generated normalized version — deliberately retained

The normalized logical relation is asset_software(asset_id, product_id, version_text, installed_at). The physical target adds version_norm, an immutable generated projection:

```text
(asset_id, product_id, version_text) -> installed_at
version_text -> version_norm
```

Under the one-semantic-value domain convention, the physical relation is in 1NF, **not in 2NF, 3NF or BCNF**. Unsupported parser output is deterministically represented by NULL; the FD is understood as a total semantic function whose result may be the unsupported marker, not SQL equality on NULL.

A strict textbook interpretation treating PostgreSQL arrays themselves as non-atomic would additionally object to 1NF in physical vector fields. The normalized version domain is one ordered version value, not a repeating relation of facts. We explicitly distinguish logical atomicity from physical array representation (also ver_from/ver_until). In M3 write a deterministic immutable generation expression; the app cannot directly modify version_norm.

A textbook lossless decomposition is:
- Installed(asset_id,product_id,version_text,installed_at)
- VersionRepresentation(version_text,version_norm)

Their intersection version_text determines all of VersionRepresentation, so natural join is lossless in the null-free semantic domain. Both FD families are preserved in separate relations. We **do not create** the extra base table: the 15-table target deliberately retains the DB-generated physical attribute to ease version matching and performance indexing; deterministic generation eliminates update discrepancy. M9 evaluates actual index impact.

### 4.2 Reported severity / CVSS metric pair — conditional redundancy

Severity is computed from cvss_score, never stored, avoiding a transitive dependency cve_id → cvss_score → severity. When a valid canonical CVSS v3.1 base vector exists and score is consistent, the scoring algorithm determines its base score: cvss_vector → cvss_score in the subset with a non-null vector. The vector is not unique across CVEs, and cvss_score is non-prime, so that restricted metric-bearing relation is in 2NF (single CK cve_id) but not 3NF or BCNF.

Because a source can supply a score without a vector and SQL null is missing information, the FD cannot be asserted over all nullable rows as a classical total dependency. We retain both reported facts to support CVE catalog display, validate consistent base vector/score when both provided, and do not claim universal BCNF for that subset. A hypothetical normalization of the complete-vector subset into Metric(vector,score) and CVEVector(cve_id,vector,other_facts) is lossless (vector determines Metric); score-only CVEs would require optional separate representation. No such extra base table is introduced. Missing scores remain unknown.

### 4.3 Ticket SLA snapshot — intentional historical fact

At creation, due_date = UTC calendar date(created_at) plus selected internal priority days (D10: 7, 14, 30, 90). Under a single fixed policy, (priority,created_at) → due_date is a non-key derived dependency. If modeled as that deterministic current-policy relation, 2NF holds (single key ticket_id) but 3NF and BCNF fail for this FD.

The actual contract treats due_date as the approved deadline snapshot at the creation event, unchanged by later SLA policy revisions. We do not claim a general FD from priority alone, or recompute old deadlines. The complete relation is BCNF under the global key FDs alone; the fixed-policy redundancy is explicitly acknowledged. Priority and created_at are immutable after creation; a future multi-policy implementation could introduce policy versioning and normalized SLA relations, but this course prototype retains the approved 15 relations. CISA source due dates in KEV are unrelated.

## 5. Lossless join and dependency preservation

Lecture 11: binary decomposition of universal R into R1 and R2 is lossless under F if (R1 ∩ R2) → R1 or R2 is in F+. Dependency preservation means the union of the projected FDs covers the original dependencies without needing a join just to check them.

**Worked example — vendor/product.** A flattened VendorProduct(product_id,vendor_id,vendor_name,product_name) repeats vendor_name across products; product_id → vendor_id,product_name and vendor_id → vendor_name. Decompose into Vendor(vendor_id,vendor_name) and Product(product_id,vendor_id,product_name). Shared vendor_id is a key for Vendor, so decomposition is lossless. Vendor and product dependencies are enforced in their respective relations; vendor_name update happens once. FK preserves existing reference. Case-insensitive vendor name and vendor/product canonical uniqueness additionally enforced.

**Worked example — CVE/CWE.** Rather than repeating CVE descriptions for every weakness, vulnerability(cve_id,...) and cwe(cwe_id,name) carry their own facts; vulnerability_cwe(cve_id,cwe_id) records pair identity. Each association row joins to exactly one parent in both dimensions via required FKs. If an original complete link relation had cve_id → CVE attributes and cwe_id → weakness attributes, the successive binary decompositions on the shared parent identifiers are lossless and preserve those dependencies. CVEs without a CWE still exist in vulnerability; use LEFT JOIN/EXISTS as appropriate instead of discarding them. Independent M:N associations (CWE and affected product) must not be joined as if their Cartesian combinations were original facts.

**Worked example — ticket/audit.** Ticket event rows are separate from ticket current state. event_id → ticket_id, event payload; ticket_id → ticket state/deadline etc. Decompose flattened event+ticket into ticket and ticket_event on ticket_id, a ticket key; for a complete event relation this is lossless and FDs remain local. It avoids overwriting past events whenever current ticket state changes.

No universal 15-way join is assumed lossless by default. All required child references yield lossless child-to-parent joins relative to the child grain. Optional parent/child participation requires outer joins if preserving all parents. Cross-row constraints, role checks, audit minimum and active-ticket restrictions are not captured by FDs alone: they need constraints and transactional enforcement. Report queries aggregate at a deliberate grain.

## 6. Conclusion

The 15-relation logical design removes repeating facts, isolates public catalog facts from tenant-owned operations, and documents PKs, alternate identity, FKs, and deletion rules. Under declared global FDs the logical relations satisfy BCNF, with explicit qualifications where domain or policy conditions create additional dependencies. The *physical* asset_software relation has a demonstrated partial-dependency exception; the complete-vector CVSS subset and fixed-policy deadline subset contain non-key derivations. We retain these controlled exceptions for practical needs rather than misstate universal normalization. M3 must implement the contract; real FK/domain, transaction and RLS evidence remains future work.

**References:** NDHU DB Systems Lectures 10–11 (FDs, 1NF–BCNF, lossless join and dependency preservation); M1 project design; PostgreSQL 16 [generated columns](https://www.postgresql.org/docs/16/ddl-generated-columns.html), [array operators](https://www.postgresql.org/docs/16/functions-array.html) and [constraints](https://www.postgresql.org/docs/16/ddl-constraints.html).
