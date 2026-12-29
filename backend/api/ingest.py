"""POST /api/ingest/web: receives one page request from the website sensor (connectors/).

What happens to each request, in order:
  1. Check the shared secret (X-Ingest-Token) and a simple rate limit.
  2. Validate the body (WebRequestIn) and run the detection rules (ingestion/web.py).
  3. Store it as a security_event: event_type "http_request", or "web_attack" if a rule fired.
  Organization: until per-site tokens exist (Milestone 3), every site reports into the default
  organization (settings.tenant_id).
  4. If a rule fired, create ONE alert per IP per 10-minute window. Scanners send many probes
     within seconds, so the investigation starts after a short settle delay (web_settle_s) and
     its evidence window ends after that delay: the agent sees the whole burst, not just probe #1.
     From there it is the normal pipeline: MCP evidence, scoring, report, human approval.

The endpoint never blocks anything on the website. It detects and investigates;
a human decides what to do.
"""

import asyncio
import time
import uuid
from collections import deque
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Request, status
from sqlalchemy import func, select

from agent.state import Alert
from backend.api.alerts import create_investigation
from core.audit import write_audit
from core.config import get_settings
from core.database import session_scope
from core.models import SecurityEvent
from core.security import constant_time_equals
from ingestion.web import WebRequestIn, detect, request_line

router = APIRouter(prefix="/api/ingest", tags=["ingest"])

_recent: deque[float] = deque()  # timestamps of accepted requests (in-memory rate limit)


def _check_rate_limit() -> None:
    now, limit = time.monotonic(), get_settings().ingest_rate_per_min
    while _recent and now - _recent[0] > 60:
        _recent.popleft()
    if len(_recent) >= limit:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "ingest rate limit reached")
    _recent.append(now)


async def _start_after(runner, delay_s: int, inv_id: str, alert: dict, tenant: str) -> None:
    await asyncio.sleep(delay_s)  # non-blocking: other requests keep being served meanwhile
    await runner.start(inv_id, alert, tenant)


def alert_id_for(ip: str, at: datetime, bucket_min: int) -> str:
    """Same IP in the same time bucket -> same alert_id -> one investigation (idempotent)."""
    bucket = at.replace(minute=at.minute - at.minute % bucket_min, second=0, microsecond=0)
    return f"WEB-{ip.replace(':', '.')}-{bucket:%Y%m%d%H%M}"


@router.post("/web", status_code=status.HTTP_202_ACCEPTED)
def ingest_web(
    body: WebRequestIn,
    request: Request,
    background: BackgroundTasks,
    x_ingest_token: str = Header(default="", alias="X-Ingest-Token"),
) -> dict:
    s = get_settings()
    if not x_ingest_token or not constant_time_equals(x_ingest_token, s.ingest_token):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid ingest token")
    _check_rate_limit()

    now = datetime.now(UTC)  # server time: the sender's clock is not trusted
    hits = detect(body)
    event_id = f"WEB-{uuid.uuid4().hex[:12]}"
    with session_scope() as db:
        db.add(
            SecurityEvent(
                event_id=event_id,
                tenant_id=s.tenant_id,
                timestamp=now,
                source="web",
                event_type="web_attack" if hits else "http_request",
                source_ip=body.ip,
                location=body.country,
                device=body.user_agent[:120] or None,
                status=",".join(h.rule for h in hits)[:120] or None,  # which rules fired
                severity="high" if hits else None,
                message=request_line(body),
            )
        )
    if not hits:
        return {"stored": event_id, "detections": []}

    # One investigation per IP per time bucket, so a 500-request scan is one alert, not 500.
    rules = ", ".join(sorted({h.rule for h in hits}))
    alert = Alert(
        alert_id=alert_id_for(body.ip, now, s.web_alert_bucket_min),
        alert_type="web_attack",
        timestamp=(now + timedelta(seconds=s.web_settle_s)).isoformat(),  # end of evidence window
        description=f"Website sensor: {rules} from {body.ip} on {body.site}",
        source_ip=body.ip,
        source_system=f"web-sensor:{body.site}"[:50],
    )
    inv_id, _, duplicate = create_investigation(alert, submitted_by="web-sensor", tenant=s.tenant_id)
    if not duplicate:
        write_audit(
            actor="ingest:web-sensor",
            actor_role=None,
            action="alert:web",
            target=alert.alert_id,
            details={"investigation_id": inv_id, "rules": [h.rule for h in hits], "site": body.site},
            tenant_id=s.tenant_id,
        )
        background.add_task(
            _start_after, request.app.state.runner, s.web_settle_s, inv_id, alert.model_dump(), s.tenant_id
        )
    return {"stored": event_id, "detections": [h.rule for h in hits], "alert_id": alert.alert_id}


@router.get("/web/stats")
def web_stats(x_ingest_token: str = Header(default="", alias="X-Ingest-Token")) -> dict:
    """Quick health check for the connector: how many requests arrived recently."""
    s = get_settings()
    if not constant_time_equals(x_ingest_token, s.ingest_token):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid ingest token")
    with session_scope() as db:
        rows = db.execute(
            select(SecurityEvent.event_type, func.count())
            .where(SecurityEvent.tenant_id == s.tenant_id, SecurityEvent.source == "web")
            .group_by(SecurityEvent.event_type)
        ).all()
    return {"web_events": dict(rows)}
