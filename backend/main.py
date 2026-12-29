"""FastAPI application: REST API for the SOC dashboard + LangGraph worker.

Run locally:  uvicorn backend.main:app --reload --port 8000     (docs at /docs)
"""

import asyncio
import logging
import re
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from sqlalchemy import select, text

from agent.graph import build_graph, load_llm
from agent.nodes import AgentDeps
from agent.tools_client import MCPToolClient
from backend.api import alerts, approvals, auth, dashboard, ingest, investigations
from backend.auth.dependencies import allowed_origins
from backend.service import InvestigationRunner
from core.audit import request_id_var
from core.config import get_settings
from core.database import SchemaOutOfDate, assert_schema_current, engine, session_scope
from core.models import Investigation

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("sentinel.backend")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    assert_schema_current()
    async with AsyncPostgresSaver.from_conn_string(s.checkpoint_url) as saver:
        # checkpoint tables are created by scripts.migrate (the app account has no DDL rights)
        deps = AgentDeps(
            tools=MCPToolClient(s.mcp_url, s.mcp_agent_token),
            llm=load_llm(s.llm_model),
            llm_name=s.llm_model or "none",
            llm_timeout_s=s.llm_timeout_s,
        )
        app.state.runner = InvestigationRunner(build_graph(deps, saver))
        log.info("LLM: %s", s.llm_model or "none (template reports)")
        recovery = asyncio.create_task(_recover_interrupted(app.state.runner))
        yield
        recovery.cancel()


async def _recover_interrupted(runner: InvestigationRunner) -> None:
    """Durable execution: investigations cut off by a restart continue from their checkpoint."""
    with session_scope() as s:
        stuck = [
            (i.id, i.alert, i.tenant_id)
            for i in s.scalars(
                select(Investigation).where(Investigation.status.in_(["queued", "running", "resuming"]))
            )
        ]
    for inv_id, alert, tenant in stuck:
        log.info("recovering investigation %s", inv_id)
        await runner.recover(inv_id, alert, tenant)


app = FastAPI(title="SentinelAI API", version="0.4.0", lifespan=lifespan)
# Cookies are only sent cross-origin to these exact origins (never "*" with credentials).
app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(allowed_origins()),
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-CSRF-Token", "X-Organization", "X-Request-ID"],
)
for r in (
    auth.router,
    alerts.router,
    investigations.router,
    approvals.router,
    dashboard.router,
    ingest.router,
):
    app.include_router(r)

_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


@app.middleware("http")
async def request_context(request: Request, call_next):
    """Give every request an id (reuse a well-formed incoming one), expose it in the response,
    and make it available to write_audit() so audit rows can be traced to a request."""
    incoming = request.headers.get("x-request-id", "")
    rid = incoming if _REQUEST_ID.match(incoming) else uuid.uuid4().hex
    token = request_id_var.set(rid)
    try:
        response = await call_next(request)
    finally:
        request_id_var.reset(token)
    response.headers["X-Request-ID"] = rid
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.get("/health/live")
def health_live() -> dict:
    """The process is up (no dependencies checked)."""
    return {"status": "ok"}


@app.get("/health/ready")
def health_ready() -> JSONResponse:
    """Dependencies are usable: database reachable and schema migrated."""
    try:
        with engine.connect() as c:
            c.execute(text("SELECT 1"))
        assert_schema_current()
    except (SchemaOutOfDate, Exception) as exc:  # noqa: BLE001 - report, never leak details
        log.warning("readiness failed: %s", type(exc).__name__)
        return JSONResponse({"status": "unavailable"}, status_code=503)
    return JSONResponse({"status": "ok", "llm": get_settings().llm_model or "none"})


@app.get("/health")
def health() -> JSONResponse:
    """Kept for the console's status dot; same as /health/ready."""
    return health_ready()
