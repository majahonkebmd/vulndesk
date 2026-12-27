# Application design (M5 foundation)

The Flask factory in `app/__init__.py` registers the authentication and administration blueprints. The browser submits forms, routes validate inputs, repositories issue parameterized PostgreSQL commands, and templates present results. The owner-only seed/migration tools remain independent of HTTP requests.

```mermaid
flowchart LR
    B[Browser] --> F[Flask route + CSRF]
    F --> S[Session digest / actor]
    S --> R[Account repository]
    R --> DB[(PostgreSQL as vulndesk_web)]
    DB --> P[Role and team row policies]
    DB --> A[Restricted auth/admin routines]
    O[Explicit migrate / seed service] --> DB
```

**Authentication:** Register as pending (no team); an administrator approves and assigns an eligible role/team. Argon2id verifies passwords. A successful login creates a new random session token; the browser has a signed cookie and the database holds only the digest. Every request loads the actor from the authoritative session and active user row. Idle sessions expire after 30 minutes, absolute lifetime is 12 hours. Logout revokes the database session. Session refresh is a short separate transaction; the subsequent route runs in its own transaction with transaction-local digest context. Invalid/expired sessions are cleared.

**Authorization:** Flask route guards deny non-admin administration; RLS independently limits all base relations. Public catalog is read-only to approved accounts. Pending users see only the approval notice. Analysts can read and write own-team inventory; viewers read own team only; admins can read all teams and write inventory with explicit target team. Finding/ticket/event modification is withheld until M7 controlled workflow routines. The database provides no direct access to user passwords, session metadata, migration metadata or account mutations.

**Error behavior:** Failed route operations roll back; duplicate, check, reference, not-null and permission failures map to generic safe messages. Unknown/locked/inactive/wrong-password logins use the same message. CSRF tokens are validated for all mutating requests; neither the role nor team is accepted as identity from client-supplied data.

The simple authentication/admin pages are functional foundations. Full inventory/catalog screens arrive in M6, workflow screens in M7, and dashboard/responsive usability work in M8. See [M5 implementation and validation](m5_auth_isolation.md).
