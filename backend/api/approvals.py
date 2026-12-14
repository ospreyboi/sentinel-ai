"""Human-in-the-loop approvals. Authorisation is enforced HERE (server-side), using the
analyst's role and the investigation's deterministic severity - never the LLM's opinion
and never just a disabled button in the UI."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from backend.auth import Analyst, require
from core.audit import write_audit
from core.config import get_settings
from core.database import session_scope
from core.models import AnalystApproval, Incident, Investigation
from core.security import can_approve

router = APIRouter(prefix="/api", tags=["approvals"])


class DecisionIn(BaseModel):
    decision: Literal["approve", "reject"]
    comments: str = Field(default="", max_length=2000)


@router.get("/approvals")
def pending(_: Analyst = Depends(require("approve_action"))) -> list[dict]:
    with session_scope() as s:
        rows = s.scalars(
            select(Investigation)
            .where(
                Investigation.tenant_id == get_settings().tenant_id,
                Investigation.status == "awaiting_approval",
            )
            .order_by(Investigation.created_at)
        )
        return [
            {
                "investigation_id": r.id,
                "alert_id": r.alert_id,
                "severity": r.severity,
                "risk_score": r.risk_score,
                "confidence": r.confidence,
                "incident_id": r.incident_id,
                "summary": ((r.result or {}).get("report") or {}).get("executive_summary"),
            }
            for r in rows
        ]


@router.post("/investigations/{inv_id}/decision")
async def decide(
    inv_id: str, body: DecisionIn, request: Request, analyst: Analyst = Depends(require("approve_action"))
) -> dict:
    def check_and_record() -> None:
        with session_scope() as s:
            inv = s.scalar(
                select(Investigation)
                .where(Investigation.id == inv_id, Investigation.tenant_id == get_settings().tenant_id)
                .with_for_update()
            )  # row lock: two analysts can't both decide
            if inv is None:
                raise HTTPException(404, "investigation not found")
            if inv.status != "awaiting_approval":
                raise HTTPException(409, f"investigation is '{inv.status}', not awaiting approval")
            if not can_approve(analyst.role, inv.severity or "critical"):
                write_audit(
                    actor=f"analyst:{analyst.id}",
                    actor_role=analyst.role,
                    action="approval:denied",
                    target=inv_id,
                    success=False,
                    details={"severity": inv.severity, "decision": body.decision},
                )
                raise HTTPException(
                    403, f"role '{analyst.role}' cannot decide on '{inv.severity}' findings; escalate to L2"
                )
            s.add(
                AnalystApproval(
                    investigation_id=inv_id,
                    incident_id=inv.incident_id,
                    analyst_id=analyst.id,
                    analyst_role=analyst.role,
                    decision=body.decision,
                    comments=body.comments,
                )
            )
            if inv.incident_id:
                inc = s.get(Incident, inv.incident_id)
                if inc is not None:
                    inc.status = "confirmed" if body.decision == "approve" else "dismissed"
            inv.status = "resuming"

    await run_in_threadpool(check_and_record)
    write_audit(
        actor=f"analyst:{analyst.id}",
        actor_role=analyst.role,
        action=f"approval:{body.decision}",
        target=inv_id,
        details={"comments": body.comments},
    )
    await request.app.state.runner.resume(
        inv_id,
        {
            "decision": body.decision,
            "analyst_id": analyst.id,
            "analyst_role": analyst.role,
            "comments": body.comments,
        },
    )
    snap = await request.app.state.runner.snapshot(inv_id)
    return {"investigation_id": inv_id, "status": snap["values"].get("status")}
