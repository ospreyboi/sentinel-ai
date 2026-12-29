# BRIEF: Milestone 2, analyst management

> For Claude Code. Read `CLAUDE.md` first. Work in the five pull requests below, in order.
> Plan each one, wait for Akshaj's "go", implement, run `make test`, summarise.

## 1. Goal
An organization's **admin** can manage the people who use SentinelAI, from the console and from a
CLI, without touching the database:

| Feature | What it does |
|---|---|
| Add a user | Admin creates an account with a role; the person sets their own password through a one-time link |
| Assign role | `admin`, `analyst` or `viewer` |
| List users | Members of the admin's organization, with search, filters and pagination |
| Update user | Change role or display name |
| Deactivate / reactivate | Blocks sign-in at once and ends existing sessions; reactivation allows sign-in again |
| Revoke sessions | Signs the user out everywhere |
| Setup link | New invitation, or a password-reset link for an existing user |
| Audit | Every administrative change is recorded |

## 2. Terms
| Term | Meaning here |
|---|---|
| Member | A user's membership in one organization: a row in `organization_memberships` (user + org + role) |
| Deactivated | Membership switched off by an admin of that organization |
| Invited | Account created, password not set yet (`users.password_hash IS NULL`) |
| Setup link | One-time URL with a random token to choose a password. Only the token's SHA-256 is stored |
| Last active admin | The only member of an organization with role `admin` that is active |
| Principal | The signed-in caller: user, organization, role (`backend/auth/dependencies.py`) |

## 3. What already exists (reuse, do not rebuild)
| Need | Already there |
|---|---|
| Admin-only check | `require("manage_users")` (`backend/auth/permissions.py`); admins already have it |
| Role change applies immediately | `get_principal` reloads memberships on every request |
| End sessions | `revoke_all(db, user_id)` in `backend/auth/sessions.py` |
| Hash a password / policy | `hash_password`, `check_policy`, `WeakPassword` in `backend/auth/password.py` |
| Random token + hash | `new_token()`, `hash_token()` in `backend/auth/sessions.py` |
| Audit in the same transaction | `write_audit(..., session=db)` in `core/audit.py` |
| CLI precedent | `scripts/users.py` (`create-admin`, `list`). Keep it for bootstrap only |
| Test helpers | `tests/db.py` and `tests/dbfixtures.py` (see `CLAUDE.md`) |

The architecture from the plan, mapped onto the code:
```
Console Team page / manage_users CLI          (frontend/src/pages/Team.tsx, scripts/manage_users.py)
        │  session cookie + X-CSRF-Token
        ▼
FastAPI  backend/api/users.py                 HTTP only: parse, call service, map errors
        │  get_principal → require("manage_users")
        ▼
Service  backend/users/service.py             every rule lives here
        │
        ├── users, organization_memberships, user_sessions, password_setup_tokens
        └── audit_logs (same transaction)
        ▼
PostgreSQL (migration 0003)
```

## 4. Design decisions
*Recommended* = reasoned default; raise it with Akshaj before changing it.

| # | Decision | Why |
|---|---|---|
| D1 | Routes under **`/api/users`**, not `/api/v1/users` *(Recommended)* | Every existing route is `/api/...`; versioning only some routes is inconsistent. Moving everything to `/api/v1` is a separate change |
| D2 | **Per-organization deactivation:** add `organization_memberships.is_active` (+ `updated_at`). Keep `users.is_active` as the global switch, set only from the CLI | A user can belong to several organizations; an admin of org A must not affect org B |
| D3 | **No password chosen or seen by the admin.** New users have `password_hash = NULL` and get a one-time **setup link** (table `password_setup_tokens`: `user_id`, `token_hash`, `purpose` invite/reset, `created_by_user_id`, `expires_at`, `used_at`) | The plan requires that initial passwords are never returned. There is no email service, so the admin copies the link (shown once) and sends it |
| D4 | Link format: `{CONSOLE_URL or first FRONTEND_ORIGIN}/#/setup?token=...`. Expiry `SETUP_LINK_TTL_HOURS=72`. Issuing a new link cancels older unused ones. Using a link revokes all the user's sessions | The part after `#` is never sent to servers, so it stays out of access logs. One live link per user |
| D5 | Public endpoints `POST /api/auth/setup/inspect {token}` → email + purpose, and `POST /api/auth/setup {token, password}` → 204. They need `check_origin`, return one generic 404 for unknown/used/expired links, and do **not** sign the user in | The token is the credential; signing in stays one code path |
| D6 | Sign-in, `get_principal` and `/me` use **active memberships only** | "Deactivated users cannot authenticate" and "takes effect immediately" |
| D7 | **Deactivation** revokes all of that user's sessions and cancels their unused setup links | The plan requires that deactivation invalidates existing sessions |
| D8 | An admin cannot change their **own** role or deactivate **themselves** (409) | Prevents locking yourself out; another admin must do it |
| D9 | **Last active admin** cannot be demoted or deactivated (409). Lock the org's admin membership rows with `SELECT … FOR UPDATE` before counting | Without the lock, two admins demoting each other at the same moment could both succeed |
| D10 | Admins **may** assign `admin` *(Recommended; the plan lists only analyst/viewer, so confirm with Akshaj)* | Otherwise the last-admin rule can only ever be satisfied through the CLI |
| D11 | Another organization's user, or a malformed UUID, gives **404**, never 403 | Invariant 12: IDs from other organizations cannot be probed |
| D12 | Creating an email that already exists anywhere → 409 "A user with this email already exists" *(Recommended)* | Simple and honest; it tells an admin that an email is registered somewhere, which is acceptable for admins only. Alternative: invite existing users into a second org (later) |
| D13 | Request models use `extra="forbid"`; PATCH accepts only `role` and `full_name` | Nobody can slip `is_active`, `email`, `organization_id` or `password` into a request |
| D14 | **CLI = API client** (`scripts/manage_users.py`, `httpx`): signs in through `/api/auth/login` (password via `getpass`), keeps the session in `~/.config/sentinel/cli-session.json` (mode 600), and sends `Origin` (the console URL, `--origin`) + `X-CSRF-Token` like the browser | The plan says "Do not create a separate authentication mechanism for the CLI". Same checks, same audit trail |
| D15 | CORS `allow_methods` gains `PATCH` (`backend/main.py`) | The console calls PATCH |

## 5. API contract
All routes below `require("manage_users")` and act only inside `principal.organization_id`.

| Method | Path | Body / query | Success | Errors |
|---|---|---|---|---|
| GET | `/api/users` | `role`, `status` (active/invited/deactivated), `q` (email/name contains), `limit` 1–100 (default 50), `offset` | 200 `{items, total, limit, offset}` | 422 bad filter |
| POST | `/api/users` | `{email, full_name?, role}` | 201 `{user, setup_url, setup_expires_at}` + `Cache-Control: no-store` | 409 exists, 422 invalid |
| GET | `/api/users/{id}` | | 200 user | 404 |
| PATCH | `/api/users/{id}` | `{role?, full_name?}` | 200 user | 404, 409 self / last admin, 422 |
| POST | `/api/users/{id}/deactivate` | | 200 user (idempotent) | 404, 409 self / last admin |
| POST | `/api/users/{id}/activate` | | 200 user (idempotent) | 404 |
| POST | `/api/users/{id}/revoke-sessions` | | 200 `{sessions_revoked}` | 404 |
| POST | `/api/users/{id}/setup-link` | | 200 `{setup_url, setup_expires_at, purpose}` + no-store | 404, 409 if deactivated |
| POST | `/api/auth/setup/inspect` | `{token}` | 200 `{email, purpose, expires_at}` | 404 generic |
| POST | `/api/auth/setup` | `{token, password}` | 204 | 404 generic, 422 weak password (link stays usable) |

User shape (the only one that leaves the service; never hashes or tokens):
```json
{"id": "uuid", "email": "a@b.c", "full_name": "Priya Shah", "role": "analyst",
 "status": "active | invited | deactivated", "member_since": "iso", "last_sign_in_at": "iso | null"}
```

## 6. Audit events
Written with `write_audit(..., session=db)` so they commit or roll back with the change.
`details` never contains tokens, links or passwords.

| Action | When | `details` |
|---|---|---|
| `user.created` | POST /api/users | `{role}` |
| `user.setup_link.issued` | create, or setup-link | `{purpose}` |
| `membership.role.changed` | role changed | `{from, to}` |
| `user.updated` | display name changed | `{fields: ["full_name"]}` |
| `user.deactivated` | deactivate | `{sessions_revoked}` |
| `user.activated` | activate | |
| `user.sessions.revoked` | revoke-sessions | `{sessions_revoked}` |
| `auth.password.set` | setup link used | `{ip}` |
| `auth.setup_link.invalid` | bad/used/expired link submitted | `{ip}` |
| `authz.access.denied` | already automatic for non-admins | |

## 7. Pull requests (in order)
| PR | Scope | Files (expected) | Done when |
|---|---|---|---|
| **1. Data + service** | Migration `0003` (D2, D3; `downgrade()` deletes users with NULL password first), model changes, `backend/users/service.py` with all rules D6–D13, active-membership filter in `get_principal`, login, `/me`, `scripts/users.py` | `core/models.py`, `core/config.py`, `migrations/versions/0003_*.py`, `backend/users/`, `backend/auth/dependencies.py`, `backend/api/auth.py`, `scripts/users.py` | `alembic check` clean; migration test still passes (upgrade → check → downgrade → upgrade); existing 138 tests green; unit tests for pure helpers |
| **2. API** | `backend/api/users.py` (thin), setup endpoints in `backend/api/auth.py`, router + CORS PATCH in `backend/main.py` | as listed | Every row of section 5 works through `TestClient` |
| **3. Security + integration tests** | `tests/integration/test_users.py`, `tests/security/test_user_admin.py` (section 8) | tests only | All section 8 tests pass; nothing in section 8 is skipped |
| **4. CLI** | `scripts/manage_users.py`: `login`, `logout`, `list`, `add`, `set-role`, `deactivate`, `activate`, `revoke-sessions`, `setup-link` (D14) | `scripts/manage_users.py`, a small test with `TestClient` or the e2e stack | Same rules apply as in the API (an analyst using the CLI gets 403) |
| **5. Console** | **Team** page (admins only in nav): table, Invite dialog (shows the link once with Copy), role select, deactivate/activate, revoke sessions, new setup link, confirm dialogs for destructive actions; public **Set password** page at `#/setup?token=` | `frontend/src/pages/Team.tsx`, `frontend/src/pages/SetupPassword.tsx`, `api.ts`, `types.ts`, `lib.ts` (routes), `App.tsx`, `styles.css` | `npm run build` passes; walk through invite → set password → sign in → deactivate → kicked out |

After PR 5: update `docs/` (new `docs/milestone-2.md` with a definition-of-done table like
`docs/milestone-1.md`), README security table and `CLAUDE.md` "Current state".

## 8. Required tests (the milestone is not done until each passes)
| # | Requirement from the plan | Test |
|---|---|---|
| T1 | An analyst cannot create another analyst | analyst `POST /api/users` → 403 + `authz.access.denied` audited; viewer too |
| T2 | An analyst cannot promote themselves to admin | analyst `PATCH /api/users/{own id}` `{role: admin}` → 403; role unchanged in DB; also `PATCH /api/auth/me`-style tricks do nothing |
| T3 | An admin cannot modify users of another organization | globex admin GET/PATCH/deactivate/activate/revoke/setup-link on an acme user → 404 for each; acme user unchanged; list never shows them |
| T4 | Deactivated users cannot authenticate | deactivate → login with the correct password → 401 with the generic message |
| T5 | Deactivation invalidates existing sessions | user signed in (`other_client`) → admin deactivates → `other_client` `/api/auth/me` → 401 |
| T6 | Role changes take effect immediately | signed-in analyst can POST `/api/alerts`; admin sets viewer; same session → 403 |
| T7 | Initial passwords are never returned | create response contains no `password`/hash; JSON of every users endpoint contains no `argon2`; setup token not in audit table |
| T8 | All administrative actions are audited | each action in section 6 produces exactly its row, with actor, target, tenant |
| T9 | Last active admin is protected | Because of D8 the only way to reach "no admin left" is two admins acting at once. (a) Admins A and B, two threads: A demotes B and B demotes A at the same moment → exactly one succeeds, the other gets 409, one admin remains. (b) Call the service's guard directly for a sole admin → 409. (c) A demotes B, then B (now analyst) cannot demote A → 403 |
| T10 | Setup links | single use (second use 404); expired (set `expires_at` in the past) 404; new link cancels the old; weak password → 422 and link still works; using a link revokes existing sessions |
| T11 | Mass assignment | POST/PATCH with `is_active`, `organization_id`, `password`, `email` (PATCH) → 422 |
| T12 | Input hygiene | malformed UUID → 404; `limit=1000` → 422; `q` with `%`/`_` does not error |
| T13 | CSRF still applies | PATCH without `X-CSRF-Token` → 403 |
| T14 | Migration | `tests/migrations` upgrade → check → downgrade → upgrade still passes with 0003 |

## 9. Pitfalls already found
| Pitfall | Avoid it by |
|---|---|
| Autogenerate proposing to drop `checkpoint*` tables | `migrations/env.py` excludes them; if they appear anyway, stop and ask |
| Changing `password_hash` to nullable breaks `downgrade()` | delete invited (NULL-password) users first, then `SET NOT NULL` |
| `ruff` line length is 110 | keep long SQLAlchemy chains on several lines |
| Tests share the IP `testclient`, so login throttling can trip | the `clean_state` fixture truncates `audit_logs`; use `unique_email()` for every user |
| CLI requests rejected with 403 "Origin not allowed" | the CLI must send `Origin` equal to an entry of `FRONTEND_ORIGIN` |
| Using `get_settings().tenant_id` in user management | use `principal.organization_id`; `tenant_id` is only the default org for the website sensor |

## 10. Out of scope
Sending email, SSO/OIDC, users changing their own password (LEARNING.md exercise 13), moving
users between organizations, deleting users (deactivate instead: audit history keeps the id),
per-site ingest tokens (Milestone 3), Postgres row-level security.

## 11. Definition of done
- [ ] Section 7 PRs merged in order, each with green `make test`, `ruff`, `make security`
- [ ] Every test in section 8 exists and passes; `make test-int` and `make eval` still pass
- [ ] Walkthrough works in the console with the demo accounts (invite, set password, sign in,
      change role, deactivate, see the audit log entries)
- [ ] `docs/milestone-2.md`, README and `CLAUDE.md` "Current state" updated
