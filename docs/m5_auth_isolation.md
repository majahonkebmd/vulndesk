# M5 — Authentication, authorization and database isolation

**Status:** Implemented; offline source checks and environment upgrade tests passed. PostgreSQL 16 restricted-login and Flask integration tests must still pass on the Windows Docker host before M5 is accepted. M0–M4 historical evidence remains unchanged.

## Implemented scope

- FR-01: Self-registration validates username, password and confirmation; optional name/email; Argon2id; defaults to pending without team, ignoring submitted privileges.
- FR-02: Row-locked credential verification and five-failure/ten-minute lockout; generic authentication failure; signed HttpOnly, SameSite=Lax cookie with random session and CSRF tokens; 30-minute idle and 12-hour absolute expiry, server-side revocation and active-account check.
- FR-03/14: Admin-only account approval, role/team changes, activation/deactivation, protected deletion, team creation/rename/deletion. The role/team FK/checks and historical references remain authoritative. Last active admin and non-closed assigned work are protected by serialized admin changes.
- NFR-01/02: Separate restricted database login; security-definer functions with fixed search path and explicit execute grants, RLS applied to all 15 base tables, safe error mapping, rollback, parameterized repository SQL, no direct event writes.

## Credential and session boundary

The original development and test bootstrap users own schema and remain available only to the dedicated migration/seed/test processes. The web process uses `vulndesk_web` (non-owner, no bypass, no superuser, no role/database creation). First apply `009_auth_isolation.sql`, then provision a distinct login password through an owner-only service. The existing seven applied SQL files and their checksums are unchanged. A new technical `vulndesk_auth.web_session` relation is outside the 15 domain relations in public; session rows cascade when unreferenced accounts are deleted. Expired rows never authenticate and are pruned for an account on successful login.

The connection sets the session digest with transaction-local `set_config`; RLS derives role and team from the active user joined to the valid session. The database password is an application service credential, not distributed to end users. The login functions intentionally trust the backend to perform Argon2id verification; compromise of that service credential or backend process is outside this course prototype's threat boundary. Direct app-user and metadata table access is denied. Owner bypass is deliberate for migration and import. The cookie is Secure only when HTTPS is configured (`VULNDESK_SECURE_COOKIE=1`); default loopback-only HTTP development is not suitable for production. Login rate limiting by account is implemented; production deployment would additionally require TLS, abuse controls, monitoring, credential reset and session cleanup procedures.

| Role | Catalog | Operational reads | Inventory writes | Account/team administration |
| --- | --- | --- | --- | --- |
| Missing/expired context | None | None | None | No |
| Pending | None | None | None | No |
| Viewer | Read | Own team | No | No |
| Analyst | Read | Own team | Own team | No |
| Administrator | Read | All teams | Explicit target team | Controlled routines |

Inherited ownership paths: software and findings → asset → team; tickets → finding → asset → team; events → ticket → finding → asset → team. Direct finding/ticket/event writes are denied at M5. M7 will enforce workflow and locking order, including assignee eligibility during concurrent ticket actions. The existing FK restricts deletion of referenced users, teams, and assets. Direct team transfer is excluded from inventory column grants.

## Upgrade from M4 (PowerShell or shell)

Preserve the development volume, seed files and current demo passwords. Do not run `down -v`.

```powershell
python scripts/setup_env.py
python scripts/validate_m5.py
docker compose --profile test rm -sf test-db
docker compose --profile test run --rm --build test
docker compose stop app
docker compose --profile migrate run --rm --build migrate
docker compose --profile migrate run --rm migrate python -m scripts.migrate --check
docker compose up --build -d --wait
docker compose exec app python -m scripts.check_env
```

The setup helper appends missing secrets without rotating existing passwords. Migration applies the new suffix and provisions the web role. The migration check must use the owner service, not the web container. Open http://127.0.0.1:8000/ in a browser and sign in using the M4 demo password; use the existing `demo_admin`, `demo_pending`, `demo_blue_analyst`, `demo_blue_viewer`, `demo_green_analyst`, and `demo_green_viewer` accounts to check the role boundaries. Register a new fictional account, approve it using the admin screen, then sign out and sign in as that account. No M4 reimport is required.

## Validation and limitations

Offline: M1/M2/M3 source checks, 16 M4 preparation tests, M5 RLS/source checks and three environment upgrade tests passed in the implementation workspace. New live tests in `tests/test_m5_auth.py` use actual restricted logins and independent owner connections; verify no context, pending, both team scopes, viewer denial, admin access, transaction reset, blocked cross-team writes, last-admin/work protections, real registration, generic login and lockout, logout revocation, expiry, CSRF, approval and deactivation.

Live test output has not yet been collected: the implementation workspace lacks Docker/PostgreSQL and installed application dependencies. Record the actual run and migration/health results after host execution; do not claim runtime verification in advance.

References: [PostgreSQL 16 row security policies](https://www.postgresql.org/docs/16/ddl-rowsecurity.html), [safe SECURITY DEFINER functions](https://www.postgresql.org/docs/16/sql-createfunction.html), [Flask session configuration](https://flask.palletsprojects.com/en/stable/config/).
