# Milestone 1: Secure identity and access

What changed, how a request is checked, and what is still left for later milestones.

## Terms

| Term | Here it means |
|---|---|
| Organization | A customer of SentinelAI (`organizations` table). Its `slug` (for example `acme`) is the `tenant_id` on every data row |
| User | A person who signs in to the console (`users`). Not the same as an **employee**, a person being monitored (`employees`) |
| Membership | User + organization + role (`organization_memberships`) |
| Role | `admin`, `analyst` or `viewer` |
| Session | One sign-in. The browser holds a random token; the database holds only its SHA-256 (`user_sessions`) |
| CSRF token | A second random value per session. The page sends it in `X-CSRF-Token`; another website cannot read it |
| Principal | The checked identity of a request: user, organization, role, permissions (`backend/auth/dependencies.py`) |

## The tables

```
organizations ──< organization_memberships >── users ──< user_sessions
      │ slug
      └──< employees, endpoints, security_events, incidents, investigations, audit_logs  (tenant_id FK)
```

The old `users` table (monitored people plus API-key analysts) became `employees`. The API-key
analysts were removed: they are replaced by real sign-in accounts.

## Signing in, step by step

`POST /api/auth/login` (`backend/api/auth.py`):

1. **Origin check.** Only pages from `FRONTEND_ORIGIN` may post credentials (stops "login CSRF").
2. **Throttle check.** At least 5 failures for this email or this IP in 15 minutes → 429. Counted
   from `auth.login.failure` audit rows, so it works across API restarts and replicas.
3. **Verify.** Look up the user case-insensitively and check the Argon2id hash. Unknown emails still
   run a dummy hash, so a timing difference does not reveal which emails exist.
4. **Same answer for every failure:** `401 Invalid email or password` (unknown email, wrong password,
   inactive account, no organization).
5. **Create the session:** two random tokens; store their hashes, expiry, IP and user agent.
6. **Set cookies:** `sentinel_session` (HttpOnly, JavaScript cannot read it) and `sentinel_csrf`
   (readable). `Secure` when `COOKIE_SECURE=true`, `SameSite=Lax` always.
7. **Audit** `auth.login.success` in the same transaction as the session.

## Every later request

`get_principal()` in `backend/auth/dependencies.py`:

| Step | Fails with |
|---|---|
| Read the session cookie, hash it, find the row | 401 |
| Revoked? Past its 8 h expiry? Idle more than 30 min? User deactivated? | 401 |
| `last_seen_at` updated at most once a minute (saves a write per request) | |
| For POST/PUT/PATCH/DELETE: Origin allowed, and `X-CSRF-Token` hashes to the session's value | 403 |
| Pick the organization from the user's memberships (optional `X-Organization` must be one of them) | 403 |

Then each route declares what it needs, for example `Depends(require("decide"))`. Missing
permission → 403 plus an `authz.access.denied` audit row.

| Permission | viewer | analyst | admin |
|---|---|---|---|
| `view_incidents`, `view_events` | ✓ | ✓ | ✓ |
| `investigate` (submit alerts) | | ✓ | ✓ |
| `decide` (approve/reject) | | low, medium | all |
| `view_audit`, `manage_users`, `manage_sites` | | | ✓ |

## Organization isolation

- Every query filters by `principal.tenant`. Asking for another organization's investigation gives
  **404**, the same as an ID that does not exist, so IDs cannot be probed.
- A `tenant_id` in a request body or query string is ignored.
- The agent: the investigation row stores the organization → `InvestigationRunner` puts it in the
  graph state → nodes open the MCP client with `connect(tenant=...)` → the client sends `X-Tenant`
  → `mcp_server/tenancy.py` stores it for that request → every tool filters by `current_tenant()`.
  The LLM never sees or picks it.
- Website-sensor events go to the default organization (`TENANT_ID`) until each site gets its own
  token in Milestone 3.

## Database accounts

| Account | Used by | Can |
|---|---|---|
| `sentinel` (owner) | `migrate`, `seed` | everything (DDL, TRUNCATE, extensions) |
| `sentinel_app` | `api`, `mcp` | read/write rows only; no CREATE/ALTER/DROP; audit log is insert + read only |

`python -m scripts.migrate` creates or updates `sentinel_app` when `APP_DB_PASSWORD` is set (Docker
always sets it). So even a SQL injection in the API could not drop tables or erase the audit trail.

## Running it

```bash
python -m scripts.migrate                     # always first; the API refuses to start on an old schema
python -m scripts.users create-admin          # first admin: prompts for email and password
python -m scripts.users list
```

Upgrading an existing v0.3 database: `migrate` detects it, marks it as revision 0001, then applies
0002. Data is kept; monitored people move to `employees`; the old demo API keys stop working.

## Tests that prove it

| Suite | Examples |
|---|---|
| `tests/unit` | role table, severity limits, Argon2id hashing, password policy |
| `tests/integration` | cookie flags, only hashes stored, logout/logout-all, expiry, idle timeout, deactivation, role matrix, 404 across organizations |
| `tests/security` | enumeration, brute force, CSRF (missing, wrong, other session, foreign origin), escalation, forged cookie, no secrets in audit, append-only audit |
| `tests/migrations` | upgrade → `alembic check` → downgrade → upgrade; backfill of old data; the app account's privileges |
| `tests/e2e` | the whole stack with the agent, run as `sentinel_app` |

## Definition of done

| Item | Status |
|---|---|
| Argon2id password hashing | Done |
| Server-side sessions, HttpOnly cookie, only hashes stored | Done |
| Absolute + idle timeout, logout, logout everywhere | Done |
| CSRF token + Origin check on state-changing requests | Done |
| Generic login error, throttling, pseudonymous failed-login id | Done |
| Roles admin / analyst / viewer enforced server-side on every route | Done |
| Existing incident and investigation endpoints enforce organization isolation | Done |
| Organization from the membership, never from the client | Done |
| Alembic migrations with default-organization backfill; downgrade works | Done |
| First admin via CLI only, one transaction, refuses when an admin exists | Done |
| Audit events: login success/failure, logout, revoke-all, access denied | Done |
| Audit events: `user.deactivated`, `membership.role.changed` | Milestone 2 (no endpoints change roles yet) |
| `/health/live` and `/health/ready` | Done |
| Dedicated non-superuser database account | Done (Docker and CI e2e) |
| Security headers (nosniff, frame deny, referrer, CSP on the console, HSTS via Caddy) | Done |
| Separate test database; unit, integration, security, migration tests | Done |
| CI: ruff, bandit (blocking), pip-audit (report only), migrations, tests, e2e | Done |
| Minimal sign-in page | Done (the console would not work without one) |

## Known limits (honest list)

- **Postgres row-level security** is not enabled. Isolation is enforced in application code and
  tested; RLS would be a second guard (LEARNING.md exercise 9).
- **Failed-login ids** are an unsalted SHA-256 prefix of the email. They avoid storing emails in
  plain text but can be matched against a list of known emails. A keyed HMAC would be stronger.
- **IP throttling** counts by the client IP that nginx/Caddy forwards. Many users behind one office
  NAT share a limit. Behind a different proxy, set `--forwarded-allow-ips` accordingly.
- **No password change or reset yet** (exercise 13). An admin can reset a password only from the
  database or by recreating the user.
- **Endpoint paths** are `/api/auth/*`, not the blueprint's `/api/v1/auth/*`, to match the existing
  API. Versioning all routes at once is a separate change.
