# Learning path

## Key terms

| Term | Meaning in this repo |
|---|---|
| `StateGraph` | LangGraph workflow: nodes + edges over a shared state (`agent/graph.py`) |
| State / reducer | `InvestigationState` TypedDict; `Annotated[list, operator.add]` = append instead of overwrite |
| Conditional edge | A router function returns the next node's name (`route_after_risk`) |
| `interrupt()` | Pauses the graph mid-node; resumed with `Command(resume=value)` |
| Checkpointer | Saves state after every step (`InMemorySaver` in tests, `AsyncPostgresSaver` in prod) |
| `thread_id` | Identifies one run's checkpoints; equals our `investigation_id` |
| MCP tool / resource / prompt | Server action / read-only context URI / reusable instruction template |
| `FastMCP` | MCP Python SDK server class (v1.x); `@mcp.tool()` turns a typed function into a tool |
| Streamable HTTP | MCP transport over HTTP POST at `/mcp` |
| `init_chat_model` | LangChain factory: `"provider:model"` → chat model |
| `with_structured_output` | Makes the LLM return a validated Pydantic object |
| Retriever | LangChain interface: query → `Document`s (`rag/retrieval.py`) |
| Embedding | Text → vector (384-dim); pgvector finds the nearest chunks by cosine distance |
| Argon2id | Slow, memory-hard password hash; a stolen hash table is expensive to crack |
| Opaque session | A random token in an HttpOnly cookie; the server keeps its hash and can revoke it |
| CSRF | A forged request from another site; stopped by the Origin check + `X-CSRF-Token` |
| RBAC | Role → permissions (`core/security.py`), checked by `require()` on every route |
| Tenant / organization | Whose data a row is; every query filters by the signed-in user's organization |
| Alembic migration | A versioned, reversible schema change (`migrations/versions/`) |

## Reading order (about 2 evenings)

| # | File | Look for |
|---|---|---|
| 1 | `data/synthetic.py` | What each of the 8 scenarios contains |
| 2 | `agent/scoring.py` | The rule table; then `pytest tests/test_scoring.py -v` |
| 3 | `agent/state.py` → `agent/graph.py` | Nodes, edges, the retry loop |
| 4 | `agent/nodes.py` | One node at a time; note how each returns a *partial* update |
| 5 | `tests/test_graph.py` | Interrupt + resume, outage handling, stub LLM |
| 6 | `mcp_server/tools.py` + `permissions.py` | Validation → `guarded` → tenant-scoped SQL → audit |
| 7 | `rag/ingestion.py` → `retrieval.py` | Split → embed → store → cosine search |
| 8 | `backend/service.py` + `api/approvals.py` | Postgres checkpointer, server-side approval |
| 9 | `frontend/src/pages/InvestigationView.tsx` | How the UI polls state, and why it never decides permissions itself |
| 10 | `backend/auth/` → `backend/api/auth.py` | Milestone 1: password → session → CSRF → role → organization ([guide](docs/milestone-1.md)) |
| 11 | `tests/security/test_attacks.py` | Each test is one attack; read the name, predict the result, then run it |

Tip: put `breakpoint()` inside a node and run `pytest tests/test_graph.py -k S01 -s` to inspect `state`.

## Exercises

**DIY** = you write it (Claude Code only hints and reviews). **Pair** = build it with Claude Code; ask it to explain each step.

| # | Type | Task | Done when |
|---|---|---|---|
| 1 | DIY | **Make the eval adversarial.** In `data/synthetic.py` add patterns that sit near the thresholds: 4 failures then success, VPN traveller with a new device, a shared NAT IP failing for 3 users, a malicious IP with no login. Add them to `FACTORIES`. | `make eval` shows misclassified cases; you explain each one in `evaluation/results/latest.md` |
| 2 | DIY | **Calibrate.** Adjust `POINTS`/thresholds so the metrics improve without overfitting. Keep a before/after table. | README has a calibration table |
| 3 | DIY | **New indicator `off_hours_login`** (+10 when the login hour is not in `typical_login_hours_utc`). Add a unit test. | Tests and eval green |
| 4 | DIY | **MCP tool `record_analyst_decision`** (blueprint tool #12): analyst roles only, writes `analyst_approvals`. Add a denial test for `ai_agent` and a stub in `inmemory_tools.py`. | Integration test passes |
| 5 | DIY | **Turn on an LLM** (Groq free). Compare template vs LLM reports and run `python -m evaluation.metrics --llm`. | Citation validity reported for the LLM |
| 6 | Pair | **"Ask SentinelAI" chat**: a ReAct agent (`langchain.agents.create_agent`) whose tools come from `langchain_mcp_adapters.client.MultiServerMCPClient`, plus a chat tab in the UI. Read-only tools only. | Can answer "what happened to U1042 this morning?" |
| 7 | Pair | **Network anomaly workflow**: firewall-deny burst scenario, category, indicator, policy doc. | New scenario passes eval |
| 8 | Pair | **Observability**: `/metrics` with Prometheus (investigations, tool latency, LLM errors) + LangSmith tracing + a Grafana dashboard in compose. | Grafana panel screenshot in README |
| 9 | Pair | **Hardening**: rate limiting on `POST /api/alerts`, OIDC sign-in alongside passwords (Keycloak), a JWT verifier in the MCP server, Postgres row-level security as a second tenant guard. | Integration tests updated |
| 10 | Pair | **Live updates** in the React console: replace polling with Server-Sent Events from FastAPI for the agent trace. | Trace steps appear without polling |
| 11 | DIY | **Deploy** to a VM (GitHub Student Pack credits) with `deploy/docker-compose.prod.yml`, then record a 3-minute demo video. | Live URL in README |
| 12 | DIY | **Add a detection rule** to `ingestion/web.py` (for example `admin_probe` for `/admin` or `/login` brute force) with tests in `tests/test_web_ingest.py`, including one normal URL that must **not** match. | Tests green, no false positives |
| 13 | DIY | **Change your password** (Milestone 1 follow-up): `POST /api/auth/password` needing the current password, the policy check, and revoking the user's *other* sessions. Add a security test. | New tests green |
| 14 | Pair | **Milestone 2: manage analysts**: admin-only endpoints to invite, change role, deactivate (audit `membership.role.changed`, `user.deactivated`), and a Team page. Rule: the last active admin cannot be removed. | Escalation tests for each endpoint |

## Using Claude Code well here
- Start sessions with: *"Read CLAUDE.md and LEARNING.md. I'm doing exercise 3 (DIY): give me hints only."*
- Ask *"explain this node line by line"* before changing it.
- After a change: *"run make test and make eval and summarise what changed in the metrics."*
- Commit after every green step: small commits make a good CV history.
