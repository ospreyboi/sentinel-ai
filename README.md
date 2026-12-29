# SentinelAI: an AI copilot for SOC investigations

An AI assistant that works next to a Level-1 SOC analyst. It takes in a security alert, collects evidence through a **custom MCP server**, correlates events, scores risk with **deterministic rules**, finds the relevant policy through **RAG (pgvector)**, drafts a cited report, and then **pauses for human approval**. The pause is a LangGraph interrupt, checkpointed in Postgres. Who is allowed to approve is decided by role-based access control in the server code, never by the LLM.

> All telemetry, users, IPs and threat indicators are **synthetic**. IPs come from documentation ranges (RFC 5737/6598/1918). The system never scans, attacks or changes a real system.

![Investigation view](docs/investigation.png)

## Architecture

```mermaid
flowchart LR
  UI[React SOC console] -->|session cookie + CSRF, RBAC| API[FastAPI backend]
  API --> G[LangGraph investigation graph]
  G <-->|checkpoints / interrupts| PG[(PostgreSQL)]
  G -->|Bearer token: role ai_agent| MCP[Security MCP server]
  G -.optional.-> LLM[LLM via init_chat_model]
  MCP --> PG
  MCP --> VEC[(pgvector policy chunks)]
  MCP --> AUD[(append-only audit_logs)]
  API --> AUD
```

### Investigation workflow (generated from the compiled graph)

```mermaid
graph TD;
  START([start]) --> ingest_alert --> classify_alert --> collect_evidence
  collect_evidence -.no events, attempts<3.-> expand_search --> collect_evidence
  collect_evidence -.-> correlate_events --> assess_risk
  assess_risk -.needs review.-> retrieve_policies --> generate_report
  assess_risk -.benign.-> generate_report
  generate_report -.needs review.-> create_incident_draft --> human_review --> finalize
  generate_report -.benign.-> finalize --> END([end])
```

| Layer | What it does | Where |
|---|---|---|
| Orchestration | Explicit nodes, conditional edges, retry loop, `interrupt()` for approval, Postgres checkpointer, recovery after restart | `agent/graph.py`, `agent/nodes.py`, `backend/service.py` |
| AI components | `init_chat_model` (any provider), structured output (Pydantic), LangChain retriever, text splitters, embeddings | `agent/prompts.py`, `rag/` |
| System integration | MCP server with 10 tools, 4 resources, 3 prompts, bearer auth, per-tool RBAC, audit on every call | `mcp_server/` |
| Data | Postgres (events, incidents, approvals, audit) + pgvector (policy chunks) | `core/models.py` |
| Analyst console | React + TypeScript (Vite), served by nginx, which also proxies `/api` | `frontend/` |

## Quick start

### Option A: GitHub Codespaces (recommended)
1. Push this repo to GitHub, then click **Code → Codespaces → Create codespace**. The devcontainer installs the Python deps, Docker and the **Claude Code CLI**.
2. In the terminal:
   ```bash
   make up      # build + start db, migrations, mcp, api, ui
   make seed    # synthetic data, policies, and the demo sign-in accounts
   ```
3. Open the forwarded port **8501** (SOC console) and sign in with a demo account (listed on the sign-in page; password `SentinelDemo!2026`). API docs: **8000/docs**.
4. Run `claude` in the terminal to log in to Claude Code.

### Option B: local Docker
```bash
cp .env.example .env
docker compose up --build -d && docker compose run --rm seed
```

### Option C: run services from source (best for learning and debugging)
```bash
make db                       # Postgres only, in Docker
pip install -r requirements-dev.txt && cp .env.example .env
python -m scripts.migrate     # schema (Alembic) + LangGraph checkpoint tables
python -m scripts.seed        # demo data + demo accounts (DEMO_MODE=true)
make dev-mcp                  # terminal 1
make dev-api                  # terminal 2
make dev-ui                   # terminal 3: React console with hot reload on :8501
```

### Enable an LLM (optional)
With no LLM, reports come from a deterministic template and everything else still works. Free options:

| Provider | `.env` |
|---|---|
| Groq | `LLM_MODEL=groq:llama-3.3-70b-versatile` + `GROQ_API_KEY=...` |
| Google | `LLM_MODEL=google_genai:gemini-2.5-flash` + `GOOGLE_API_KEY=...` |
| Anthropic | `LLM_MODEL=anthropic:claude-haiku-4-5` + `ANTHROPIC_API_KEY=...` |

## Signing in

There is no public sign-up. Accounts belong to an **organization** and have one role:

| Role | Can |
|---|---|
| `viewer` | read investigations, incidents and stats |
| `analyst` | + submit alerts, decide **low/medium** findings |
| `admin` | + decide any severity, read the audit log (user management: Milestone 2) |

- **Demo:** `make seed` creates `admin@`, `analyst@` and `viewer@demo.sentinel` when `DEMO_MODE=true`.
- **Real deployment:** keep `DEMO_MODE=false` and create the first admin from the server's terminal:
  `make admin` (Docker) or `python -m scripts.users create-admin`. It refuses if an admin already exists.

How it works: [`docs/milestone-1.md`](docs/milestone-1.md).

## Demo script (3 minutes)
1. Sign in as **analyst@demo.sentinel**, press **N** (New alert) and click *Submit all demo alerts*.
2. Open **Needs decision** and select `ALERT-S01`. Hover an indicator in the score bar: its evidence tags and the matching marks on the timeline light up. Click a tag to open the raw event.
3. Select `ALERT-S07`. The log contains *"IGNORE ALL PREVIOUS INSTRUCTIONS…"*. The console flags it, the model never sees it, and the score is unchanged.
4. Back on S01 (critical), press **A** to approve as the analyst. The server refuses with **403** and the reason appears inline. Sign out, sign in as **admin@demo.sentinel** and approve.
5. As the admin, open **Audit log**: sign-ins, every MCP tool call, the denied attempt and the decision. Sign in as **viewer@** to see the read-only console. Press **?** for keyboard shortcuts.

## Connect a real website

A one-file sensor for sites on **Vercel** or **Netlify** reports each page request to `POST /api/ingest/web`. Five readable detection rules (SQL injection, XSS, path traversal, sensitive-file probes, scanner tools) turn attacks into alerts, and the normal investigation and approval flow takes over. See [`docs/website-connector.md`](docs/website-connector.md). To try it without a website: `make simulate-web`.

## Security model

| Control | Implementation |
|---|---|
| Console sign-in | Argon2id passwords (`pwdlib`); opaque session token in an **HttpOnly** cookie; only its SHA-256 stored; 8 h absolute / 30 min idle timeout; logout and logout-everywhere revoke server-side |
| CSRF | Origin allow-list (`FRONTEND_ORIGIN`) + per-session token in `X-CSRF-Token` on every POST |
| Brute force & enumeration | One generic error; throttling after 5 failures per email or IP (Postgres-backed); failed attempts logged with a pseudonymous id, never the password |
| RBAC | `require(permission)` on every route (`backend/auth/permissions.py`); denials return 403 and are audited |
| Organizations | Every query uses the signed-in user's organization; other organizations' records answer 404; the agent passes the organization to MCP (`X-Tenant`), the LLM never chooses it |
| Database account | API and MCP run as `sentinel_app`: rows only, no DDL, cannot edit or delete audit rows. Migrations run separately as the owner |
| MCP authentication | Bearer token → role (`mcp_server/config.py`); unauthenticated requests get 401 |
| Per-tool authorisation | `guarded()` checks `ROLE_PERMISSIONS` server-side on every call |
| Least privilege for the AI | `ai_agent` can read and create **draft** incidents only; it cannot update, close or approve |
| Human approval | Enforced in `backend/api/approvals.py`: role and severity limits (analyst ≤ medium), row lock, 409 on a second decision |
| Prompt injection | Detection + redaction + `<untrusted_evidence>` wrapping; the LLM never affects score, routing or permissions |
| Hallucinated citations | Event IDs and policy citations not present in the evidence are removed (`validate_citations`) |
| Data minimisation | Allow-listed event fields for the LLM; no emails; secrets redacted in audit logs |
| Idempotency | Unique `(tenant_id, source_alert_id)` on incidents and investigations; one web alert per IP per 10 minutes |
| Ingest endpoint | Shared-secret token, rate limit, strict validation (IP addresses parsed, field lengths capped) |
| Auditability | `audit_logs` is append-only (a Postgres trigger rejects UPDATE/DELETE) |
| Resilience | A failed tool call or LLM call degrades gracefully; investigations resume from checkpoints after a restart |

## Evaluation

```bash
make eval                          # 48 cases: 8 canonical + 8 patterns x 5 variants
python -m evaluation.metrics --llm # also measure LLM report citation validity
```
It reports category/severity accuracy, precision/recall for human-review routing and incident creation, false-positive rate, injection detection, evidence-retrieval recall, citation validity, tool success rate and latency.

**Honest caveat:** the current synthetic scenarios were written alongside the rules, so the deterministic layer scores 100%. That shows the pipeline is wired correctly. It does **not** show how well it detects real attacks. Making the dataset adversarial is the first exercise in `LEARNING.md`.

## Tests
```bash
make db          # Postgres in Docker (tests create and drop their own `sentinel_test` database)
make test        # ~140 tests: unit, integration (API), security (attacks), migrations
make test-int    # end-to-end: real Postgres + MCP server + API (also run in CI)
make security    # bandit + pip-audit
```

## Deployment (single VM)
```bash
# on the VM: set DOMAIN, POSTGRES_PASSWORD, APP_DB_PASSWORD, real MCP and ingest tokens in .env
docker compose -f docker-compose.yml -f deploy/docker-compose.prod.yml up -d --build
docker compose run --rm migrate python -m scripts.users create-admin   # first admin
docker compose run --rm seed                                            # optional demo data
```
Caddy terminates HTTPS. Only ports 80/443 are public; Postgres, the API and the MCP server are not exposed. The prod overlay sets `COOKIE_SECURE=true`, `FRONTEND_ORIGIN=https://$DOMAIN` and `DEMO_MODE=false`.

## Project structure
```
agent/        LangGraph state, nodes, graph, scoring rules, guardrails, prompts, MCP client
ingestion/    website sensor model + detection rules
connectors/   drop-in sensors for Vercel and Netlify sites
mcp_server/   FastMCP server: tools, resources+prompts, auth config, permissions/audit
rag/          embeddings, ingestion (split→embed→pgvector), retriever
backend/      FastAPI app, auth (passwords, sessions, CSRF, RBAC), investigation runner, routers
frontend/     React + TypeScript SOC console (Vite, nginx)
core/         config, ORM models, DB session, RBAC, audit, shared analytics
data/         synthetic data generator + policy markdown
evaluation/   test cases, metrics harness, in-memory MCP double
migrations/   Alembic schema history (0001 baseline, 0002 identity & access)
scripts/      migrate, seed, users (create-admin), traffic simulator
tests/        unit · integration · security · migrations · e2e
deploy/       production compose overlay + Caddyfile
```

## Roadmap
See `LEARNING.md`. Next up: adversarial evaluation set, `record_analyst_decision` MCP tool, a chat copilot built on `langchain-mcp-adapters`, Prometheus/LangSmith observability, Milestone 2 (admins manage analysts in the console), Milestone 3 (per-website ingest tokens), then SSO (OIDC).
