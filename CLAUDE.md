# CLAUDE.md: SentinelAI

## Who I am working with
Akshaj, a B.Tech student, is building this to learn LangGraph, LangChain and MCP, and for his CV.
He learns hands-on and wants to understand each piece before moving on.

## Learning mode (important)
- Exercises in `LEARNING.md` marked **DIY** are his to write. If he asks for help on one,
  give hints, point to the relevant file and line, review his code, and suggest tests. Do NOT
  write the solution unless he explicitly says "write it for me".
- For tasks marked **Pair**, first propose a short plan and the files you will touch, then
  implement in small steps and explain each LangGraph/LangChain/MCP concept as it appears.
- Define new terms and notation in a small table before explaining them.
- Prefer direct edits over describing changes.

## Commands
- `make test`: offline unit + graph tests (must stay green)
- `make eval`: evaluation harness; report metric changes when touching `agent/scoring.py`
- `make test-int`: needs Postgres (`make db`) and a seeded DB
- `ruff check . && ruff format .`
- Run from source: `make dev-mcp`, `make dev-api`, `make dev-ui` (React console on :8501)
- Frontend: `cd frontend && npm run build` type-checks and bundles

## Architecture invariants (do not break)
1. The LLM never sets score, severity, routing or permissions. Those come from `agent/scoring.py`
   and server-side checks.
2. Every MCP tool goes through `guarded(tool, permission, args)` and scopes queries by tenant_id.
3. The `ai_agent` role stays least-privilege (read + draft incidents). New write tools need a new
   permission in `core/security.py` and a denial test.
4. Approvals are enforced in `backend/api/approvals.py`, never only in the UI.
5. `human_review` must not do side effects before `interrupt()` (the node re-runs on resume).
6. Telemetry text is untrusted: pass it to the LLM only through `agent/guardrails.event_for_llm`.
7. Any new MCP tool also gets an implementation in `evaluation/inmemory_tools.py`, so tests and
   evaluation keep running offline.
8. The website sensor (`connectors/`) must never block or slow the site: report with waitUntil, catch all errors.
9. Detection rules in `ingestion/web.py` need a positive and a negative test each.
10. Synthetic data only. Never add real IPs, malware or scanning code.

## Conventions
Frontend: React + TypeScript, plain CSS with tokens in `frontend/src/styles.css` (graphite neutrals, one
steel-cyan accent, severity colours only for meaning, lucide icons at 16px / 1.5 stroke, no emoji).
The UI never enforces permissions; it only displays what the server allows or refuses.
Python 3.12, type hints, Pydantic for validation, SQLAlchemy 2.0 style, line length 110.
Tests are async-friendly (`asyncio_mode=auto`). Put pure logic in testable functions
(see `core/analytics.py`, `agent/scoring.py`).
