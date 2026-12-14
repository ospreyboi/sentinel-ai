from fastapi import APIRouter, Depends
from sqlalchemy import func, select

from backend.auth import Analyst, current_analyst, require
from core.config import get_settings
from core.database import session_scope
from core.models import AuditLog, Incident, Investigation, SecurityEvent

router = APIRouter(prefix="/api", tags=["dashboard"])


@router.get("/stats")
def stats(_: Analyst = Depends(current_analyst)) -> dict:
    t = get_settings().tenant_id
    with session_scope() as s:
        by_status = dict(
            s.execute(
                select(Investigation.status, func.count())
                .where(Investigation.tenant_id == t)
                .group_by(Investigation.status)
            ).all()
        )
        inc_sev = dict(
            s.execute(
                select(Incident.severity, func.count())
                .where(Incident.tenant_id == t, Incident.status.in_(["draft", "confirmed"]))
                .group_by(Incident.severity)
            ).all()
        )
        avg_s = s.scalar(
            select(
                func.avg(func.extract("epoch", Investigation.updated_at - Investigation.created_at))
            ).where(
                Investigation.tenant_id == t, Investigation.status.in_(["closed_benign", "awaiting_approval"])
            )
        )
        return {
            "total_events": s.scalar(
                select(func.count()).select_from(SecurityEvent).where(SecurityEvent.tenant_id == t)
            ),
            "open_incidents": sum(inc_sev.values()),
            "critical_high_incidents": inc_sev.get("critical", 0) + inc_sev.get("high", 0),
            "investigations_by_status": by_status,
            "avg_time_to_triage_s": round(float(avg_s), 2) if avg_s else None,
        }


@router.get("/audit")
def audit(limit: int = 200, _: Analyst = Depends(require("view_audit"))) -> list[dict]:
    with session_scope() as s:
        rows = s.scalars(
            select(AuditLog)
            .where(AuditLog.tenant_id == get_settings().tenant_id)
            .order_by(AuditLog.id.desc())
            .limit(min(limit, 1000))
        )
        return [
            {
                "id": r.id,
                "at": r.created_at.isoformat(),
                "actor": r.actor,
                "role": r.actor_role,
                "action": r.action,
                "target": r.target,
                "success": r.success,
                "latency_ms": r.latency_ms,
                "details": r.details,
            }
            for r in rows
        ]
