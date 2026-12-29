"""Runs LangGraph investigations and mirrors their state into the `investigations` table.

The checkpointer is the source of truth for workflow state; the table is a queryable
projection for the dashboard.
"""

import logging
from typing import Any

from langgraph.types import Command
from starlette.concurrency import run_in_threadpool

from core.audit import write_audit
from core.database import session_scope
from core.models import Investigation

log = logging.getLogger("sentinel.service")

RESULT_KEYS = (
    "alert_category",
    "severity",
    "risk_score",
    "confidence",
    "score_breakdown",
    "review_reasons",
    "needs_review",
    "timeline",
    "injection_findings",
    "policies",
    "report",
    "incident",
    "analyst_decision",
    "status",
    "trace",
    "errors",
    "lookback_hours",
    "evidence_attempts",
)


def _cfg(inv_id: str) -> dict:
    return {"configurable": {"thread_id": inv_id}}


class InvestigationRunner:
    def __init__(self, graph):
        self.graph = graph

    async def start(self, inv_id: str, alert: dict, tenant: str) -> None:
        """`tenant` comes from the investigation row (set from the signed-in user's organization
        or the website sensor), never from the LLM. The agent passes it to the MCP server."""
        await self._set(inv_id, status="running")
        try:
            await self.graph.ainvoke(
                {"investigation_id": inv_id, "alert": alert, "tenant": tenant}, _cfg(inv_id)
            )
        except Exception as exc:
            log.exception("investigation %s failed", inv_id)
            await self._set(inv_id, status="failed", error=f"{type(exc).__name__}: {exc}")
            return
        await self.sync(inv_id)

    async def resume(self, inv_id: str, decision: dict) -> None:
        try:
            await self.graph.ainvoke(Command(resume=decision), _cfg(inv_id))
        except Exception as exc:
            log.exception("resume %s failed", inv_id)
            await self._set(inv_id, status="failed", error=f"{type(exc).__name__}: {exc}")
            return
        await self.sync(inv_id)

    async def recover(self, inv_id: str, alert: dict, tenant: str) -> None:
        """After a restart: continue from the last checkpoint, or start if none exists."""
        snap = await self.graph.aget_state(_cfg(inv_id))
        if not snap.values:
            return await self.start(inv_id, alert, tenant)
        if snap.next and not self._interrupts(snap):
            await self.graph.ainvoke(None, _cfg(inv_id))  # None = resume from checkpoint
        await self.sync(inv_id)

    async def snapshot(self, inv_id: str) -> dict[str, Any]:
        snap = await self.graph.aget_state(_cfg(inv_id))
        return {
            "values": {k: snap.values.get(k) for k in RESULT_KEYS if k in snap.values},
            "next": list(snap.next),
            "pending_approval": self._interrupts(snap),
        }

    @staticmethod
    def _interrupts(snap) -> list[Any]:
        return [i.value for t in snap.tasks for i in getattr(t, "interrupts", ())]

    async def sync(self, inv_id: str) -> None:
        snap = await self.snapshot(inv_id)
        v = snap["values"]
        tenant = (await self.graph.aget_state(_cfg(inv_id))).values.get("tenant")
        status = "awaiting_approval" if snap["pending_approval"] else v.get("status", "unknown")
        await self._set(
            inv_id,
            status=status,
            severity=v.get("severity"),
            risk_score=v.get("risk_score"),
            confidence=v.get("confidence"),
            incident_id=(v.get("incident") or {}).get("incident_id"),
            result=v,
        )
        write_audit(
            actor="agent:sentinel",
            actor_role="ai_agent",
            action="investigation:sync",
            target=inv_id,
            details={"status": status, "score": v.get("risk_score")},
            tenant_id=tenant,
        )

    @staticmethod
    async def _set(inv_id: str, **fields: Any) -> None:
        def _write() -> None:
            with session_scope() as s:
                inv = s.get(Investigation, inv_id)  # id is a UUID: unique across tenants
                if inv is None:
                    return
                for k, v in fields.items():
                    setattr(inv, k, v)

        await run_in_threadpool(_write)
