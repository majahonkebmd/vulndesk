# Application design (M5–M8)

The Flask factory in `app/__init__.py` registers the authentication, administration, inventory, catalog, workflow and dashboard blueprints. The browser submits forms, routes validate inputs, repositories issue parameterized PostgreSQL commands, and templates present results. The owner-only seed/migration tools remain independent of HTTP requests.

```mermaid
flowchart LR
    B[Browser] --> F[Flask route + CSRF]
    F --> S[Session digest / actor]
    S --> R[Account, inventory, catalog, workflow and reporting repositories]
    R --> DB[(PostgreSQL as vulndesk_web)]
    DB --> P[Role and team row policies]
    DB --> A[Restricted auth/admin routines]
    O[Explicit migrate / seed service] --> DB
```

**Authentication:** Register as pending (no team); an administrator approves and assigns an eligible role/team. Argon2id verifies passwords. A successful login creates a new random session token; the browser has a signed cookie and the database holds only the digest. Every request loads the actor from the authoritative session and active user row. Idle sessions expire after 30 minutes, absolute lifetime is 12 hours. Logout revokes the database session. Session refresh is a short separate transaction; the subsequent route runs in its own transaction with transaction-local digest context. Invalid/expired sessions are cleared.

**Authorization:** Flask route guards deny non-admin administration; RLS independently limits all base relations. Public catalog is read-only to approved accounts. Pending users see only the approval notice. Analysts can read and write own-team inventory; viewers read own team only; admins can read all teams and write inventory with explicit target team. Finding/ticket/event changes are available only through the M7 controlled routines; the web role still has no direct DML grants on those tables. The database provides no direct access to user passwords, session metadata, migration metadata or account mutations.

**Error behavior:** Failed route operations roll back; duplicate, check, reference, not-null and permission failures map to generic safe messages. Unknown/locked/inactive/wrong-password logins use the same message. CSRF tokens are validated for all mutating requests; neither the role nor team is accepted as identity from client-supplied data.

**Inventory:** `/assets/` reads only RLS-visible assets; viewers cannot enter mutation routes. Analysts derive the team from the verified actor; administrators select a target team when creating an asset. Existing asset IDs determine the target for edit/delete; ownership is immutable. Software CRUD uses the composite (asset, product, original version) key and preserves raw text. PostgreSQL computes normalized versions; unknown/unsupported versions are explicitly flagged.

**Catalog:** `/catalog/` is read-only to approved accounts. Literal search and fixed filters are bound parameters; correlated EXISTS predicates ensure one row per CVE/asset. Details join severity, KEV and latest dated EPSS and separately retrieve ranges and CWEs. Both lists use bounded deterministic pagination.

**Workflow:** The Findings page refreshes supported product/version matches, ranks potential exposures and preserves historical findings. Ticket pages create, claim, assign, transition, close and comment through narrowly scoped database routines. A transaction-wide advisory lock shared with M5 admin eligibility changes and before-statement inventory triggers serializes mutations. Status/assignee changes and their audit events commit or roll back together. Views inherit RLS; viewers read but cannot mutate. The M8 dashboard is read-only and shares navigation with these pages. See [M7 implementation](m7_remediation_workflow.md). See [M5 implementation and validation](m5_auth_isolation.md) and [M6 implementation](m6_inventory_catalog.md).

**Dashboard:** Approved actors land on `/dashboard/`. Team filters are parsed and checked against authorized teams, not used as identity. The restricted web role executes one parameterized report statement with existing RLS, grouping only current finding rows; independently aggregated non-closed tickets use the internal UTC due-date boundary. Ranked current findings and overdue tickets are bounded to 10 each, with scoped drill-downs, zero counts and clear empty states. No new grants or migrations. See [M8 implementation](m8_dashboard_reporting.md).
