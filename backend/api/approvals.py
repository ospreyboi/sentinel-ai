"""Human-in-the-loop approvals. Authorisation is enforced HERE (server-side), using the
caller's role and the investigation's deterministic severity - never the LLM's opinion
and never just a disabled button in the UI.

  admin    decides findings of any severity
  analyst  decides low and medium only ("restricted remediation")
  viewer   cannot decide (no `decide` permission)
"""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from backend.auth.permissions import Principal, require
from core.audit import write_audit
from core.database import session_scope
from core.models import AnalystApproval, Incident, Investigation
from core.security import can_approve

router = APIRouter(prefix="/api", tags=["approvals"])


class DecisionIn(BaseModel):
    decision: Literal["approve", "reject"]
    comments: str = Field(default="", max_length=2000)


@router.get("/approvals")
def pending(principal: Principal = Depends(require("view_incidents"))) -> list[dict]:
    with session_scope() as s:
        rows = s.scalars(
            select(Investigation)
            .where(Investigation.tenant_id == principal.tenant, Investigation.status == "awaiting_approval")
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
    inv_id: str, body: DecisionIn, request: Request, principal: Principal = Depends(require("decide"))
) -> dict:
    def check_and_record() -> None:
        with session_scope() as s:
            inv = s.scalar(
                select(Investigation)
                .where(Investigation.id == inv_id, Investigation.tenant_id == principal.tenant)
                .with_for_update()  # row lock: two analysts can't both decide
            )
            if inv is None:  # also the answer for another organization's investigation
                raise HTTPException(404, "investigation not found")
            if inv.status != "awaiting_approval":
                raise HTTPException(409, f"investigation is '{inv.status}', not awaiting approval")
            if not can_approve(principal.role, inv.severity or "critical"):
                write_audit(
                    actor=principal.actor,
                    actor_role=principal.role,
                    action="approval:denied",
                    target=inv_id,
                    success=False,
                    details={"severity": inv.severity, "decision": body.decision},
                    tenant_id=principal.tenant,
                    actor_user_id=principal.user_id,
                )
                raise HTTPException(
                    403,
                    f"role '{principal.role}' cannot decide '{inv.severity}' findings; escalate to an admin",
                )
            s.add(
                AnalystApproval(
                    investigation_id=inv_id,
                    incident_id=inv.incident_id,
                    analyst_id=principal.user_id,
                    analyst_role=principal.role,
                    decision=body.decision,
                    comments=body.comments,
                )
            )
            if inv.incident_id:
                inc = s.get(Incident, inv.incident_id)
                if inc is not None:
                    inc.status = "confirmed" if body.decision == "approve" else "dismissed"
            inv.status = "resuming"
            write_audit(  # same transaction as the decision itself
                actor=principal.actor,
                actor_role=principal.role,
                action=f"approval:{body.decision}",
                target=inv_id,
                details={"comments": body.comments},
                tenant_id=principal.tenant,
                actor_user_id=principal.user_id,
                session=s,
            )

    await run_in_threadpool(check_and_record)
    await request.app.state.runner.resume(
        inv_id,
        {
            "decision": body.decision,
            "analyst_id": principal.email,
            "analyst_role": principal.role,
            "comments": body.comments,
        },
    )
    snap = await request.app.state.runner.snapshot(inv_id)
    return {"investigation_id": inv_id, "status": snap["values"].get("status")}
