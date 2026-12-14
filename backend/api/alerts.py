"""Alert intake. Submitting an alert creates an investigation and runs it in the background."""

from fastapi import APIRouter, BackgroundTasks, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from agent.state import Alert
from backend.auth import Analyst, current_analyst
from core.audit import write_audit
from core.config import get_settings
from core.database import session_scope
from core.models import Investigation
from data.synthetic import canonical_scenarios

router = APIRouter(prefix="/api", tags=["alerts"])


@router.get("/scenarios")
def list_scenarios(_: Analyst = Depends(current_analyst)) -> list[dict]:
    """Demo alerts matching the seeded synthetic data."""
    return [
        {"id": s.id, "name": s.name, "alert": s.alert, "expected": s.expected} for s in canonical_scenarios()
    ]


@router.post("/alerts", status_code=status.HTTP_202_ACCEPTED)
def submit_alert(
    alert: Alert, request: Request, background: BackgroundTasks, analyst: Analyst = Depends(current_analyst)
) -> dict:
    """Idempotent per alert_id: resubmitting returns the existing investigation."""
    tenant = get_settings().tenant_id
    try:
        with session_scope() as s:
            inv = Investigation(
                tenant_id=tenant,
                alert_id=alert.alert_id,
                alert=alert.model_dump(),
                status="queued",
                submitted_by=analyst.id,
            )
            s.add(inv)
            s.flush()
            inv_id = inv.id
    except IntegrityError:
        with session_scope() as s:
            existing = s.scalar(
                select(Investigation).where(
                    Investigation.tenant_id == tenant, Investigation.alert_id == alert.alert_id
                )
            )
            return {"investigation_id": existing.id, "status": existing.status, "duplicate": True}

    write_audit(
        actor=f"analyst:{analyst.id}",
        actor_role=analyst.role,
        action="alert:submit",
        target=alert.alert_id,
        details={"investigation_id": inv_id},
    )
    background.add_task(request.app.state.runner.start, inv_id, alert.model_dump())
    return {"investigation_id": inv_id, "status": "queued", "duplicate": False}
