from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select

from backend.auth import Analyst, current_analyst
from core.config import get_settings
from core.database import session_scope
from core.models import Incident, Investigation

router = APIRouter(prefix="/api", tags=["investigations"])


def _row(i: Investigation) -> dict:
    return {
        "investigation_id": i.id,
        "alert_id": i.alert_id,
        "alert_type": i.alert.get("alert_type"),
        "user_id": i.alert.get("user_id"),
        "source_ip": i.alert.get("source_ip"),
        "status": i.status,
        "severity": i.severity,
        "risk_score": i.risk_score,
        "confidence": i.confidence,
        "category": (i.result or {}).get("alert_category"),
        "incident_id": i.incident_id,
        "created_at": i.created_at.isoformat() if i.created_at else None,
        "updated_at": i.updated_at.isoformat() if i.updated_at else None,
        "error": i.error,
    }


@router.get("/me")
def me(analyst: Analyst = Depends(current_analyst)) -> dict:
    """Who the API key belongs to, and what that role may do (drives the UI)."""
    from core.security import APPROVAL_LIMITS, ROLE_PERMISSIONS

    return {
        "id": analyst.id,
        "name": analyst.name,
        "role": analyst.role,
        "permissions": sorted(ROLE_PERMISSIONS.get(analyst.role, set())),
        "can_approve_severities": sorted(APPROVAL_LIMITS.get(analyst.role, set())),
    }


@router.get("/investigations")
def list_investigations(
    status: str | None = None, limit: int = 100, _: Analyst = Depends(current_analyst)
) -> list[dict]:
    stmt = select(Investigation).where(Investigation.tenant_id == get_settings().tenant_id)
    if status:
        stmt = stmt.where(Investigation.status == status)
    with session_scope() as s:
        rows = s.scalars(stmt.order_by(Investigation.created_at.desc()).limit(min(limit, 500)))
        return [_row(r) for r in rows]


@router.get("/investigations/{inv_id}")
async def get_investigation(inv_id: str, request: Request, _: Analyst = Depends(current_analyst)) -> dict:
    with session_scope() as s:
        inv = s.scalar(
            select(Investigation).where(
                Investigation.id == inv_id, Investigation.tenant_id == get_settings().tenant_id
            )
        )
        if inv is None:
            raise HTTPException(404, "investigation not found")
        row = _row(inv) | {"alert": inv.alert}
    snap = await request.app.state.runner.snapshot(inv_id)
    return row | {"state": snap["values"], "pending_approval": snap["pending_approval"]}


@router.get("/incidents")
def list_incidents(_: Analyst = Depends(current_analyst)) -> list[dict]:
    with session_scope() as s:
        rows = s.scalars(
            select(Incident)
            .where(Incident.tenant_id == get_settings().tenant_id)
            .order_by(Incident.created_at.desc())
            .limit(200)
        )
        return [
            {
                "incident_id": r.id,
                "title": r.title,
                "severity": r.severity,
                "status": r.status,
                "risk_score": r.risk_score,
                "confidence": r.confidence,
                "created_by": r.created_by,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
