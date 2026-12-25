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


def create_investigation(alert: Alert, submitted_by: str) -> tuple[str, str, bool]:
    """Insert an investigation row for an alert. Idempotent per (tenant, alert_id):
    a second call with the same alert_id returns the existing one with duplicate=True.
    Returns (investigation_id, status, duplicate). Shared by analysts and the website sensor."""
    tenant = get_settings().tenant_id
    try:
        with session_scope() as s:
            inv = Investigation(
                tenant_id=tenant,
                alert_id=alert.alert_id,
                alert=alert.model_dump(),
                status="queued",
                submitted_by=submitted_by,
            )
            s.add(inv)
            s.flush()
            return inv.id, "queued", False
    except IntegrityError:
        with session_scope() as s:
            existing = s.scalar(
                select(Investigation).where(
                    Investigation.tenant_id == tenant, Investigation.alert_id == alert.alert_id
                )
            )
            return existing.id, existing.status, True


@router.post("/alerts", status_code=status.HTTP_202_ACCEPTED)
def submit_alert(
    alert: Alert, request: Request, background: BackgroundTasks, analyst: Analyst = Depends(current_analyst)
) -> dict:
    """Idempotent per alert_id: resubmitting returns the existing investigation."""
    inv_id, inv_status, duplicate = create_investigation(alert, submitted_by=analyst.id)
    if duplicate:
        return {"investigation_id": inv_id, "status": inv_status, "duplicate": True}
    write_audit(
        actor=f"analyst:{analyst.id}",
        actor_role=analyst.role,
        action="alert:submit",
        target=alert.alert_id,
        details={"investigation_id": inv_id},
    )
    background.add_task(request.app.state.runner.start, inv_id, alert.model_dump())
    return {"investigation_id": inv_id, "status": "queued", "duplicate": False}
