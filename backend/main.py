"""FastAPI application: REST API for the SOC dashboard + LangGraph worker.

Run locally:  uvicorn backend.main:app --reload --port 8000     (docs at /docs)
"""

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from sqlalchemy import select, text

from agent.graph import build_graph, load_llm
from agent.nodes import AgentDeps
from agent.tools_client import MCPToolClient
from backend.api import alerts, approvals, dashboard, ingest, investigations
from backend.service import InvestigationRunner
from core.config import get_settings
from core.database import engine, init_db, session_scope
from core.models import Investigation

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("sentinel.backend")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    init_db()
    async with AsyncPostgresSaver.from_conn_string(s.checkpoint_url) as saver:
        await saver.setup()  # creates LangGraph checkpoint tables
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
            (i.id, i.alert)
            for i in s.scalars(
                select(Investigation).where(Investigation.status.in_(["queued", "running", "resuming"]))
            )
        ]
    for inv_id, alert in stuck:
        log.info("recovering investigation %s", inv_id)
        await runner.recover(inv_id, alert)


app = FastAPI(title="SentinelAI API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins.split(","),
    allow_methods=["GET", "POST"],
    allow_headers=["X-API-Key", "Content-Type"],
)
for r in (alerts.router, investigations.router, approvals.router, dashboard.router, ingest.router):
    app.include_router(r)


@app.get("/health")
def health() -> dict:
    with engine.connect() as c:
        c.execute(text("SELECT 1"))
    return {"status": "ok", "llm": get_settings().llm_model or "none"}
