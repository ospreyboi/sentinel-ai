"""Security Operations MCP tools. Every tool:
1. validates input (Pydantic via type hints + explicit checks),
2. checks the caller's role server-side (guarded),
3. scopes every query to the tenant,
4. returns JSON-serialisable dicts, and
5. is audited.
"""

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from mcp.server.fastmcp import FastMCP
from pydantic import Field
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert

from core.analytics import build_user_profile, is_internal_ip, parse_ts
from core.database import session_scope
from core.models import (
    Employee,
    Endpoint,
    Incident,
    IncidentEvent,
    SecurityEvent,
    ThreatIndicator,
)
from mcp_server.permissions import ToolPermissionError, guarded
from mcp_server.tenancy import current_tenant

Severity = Literal["low", "medium", "high", "critical"]
EventType = Literal[
    "login_success",
    "login_failure",
    "password_change",
    "account_lockout",
    "connection_allowed",
    "connection_denied",
    "endpoint_alert",
    "http_request",
    "web_attack",
]


def _tenant() -> str:
    return current_tenant()  # from X-Tenant (see tenancy.py), never from tool arguments


def event_to_dict(e: SecurityEvent) -> dict:
    return {
        "event_id": e.event_id,
        "timestamp": e.timestamp.astimezone(UTC).isoformat(),
        "source": e.source,
        "event_type": e.event_type,
        "user_id": e.user_id,
        "source_ip": e.source_ip,
        "dest_ip": e.dest_ip,
        "dest_port": e.dest_port,
        "endpoint_id": e.endpoint_id,
        "location": e.location,
        "device": e.device,
        "status": e.status,
        "severity": e.severity,
        "message": e.message,
    }


def incident_to_dict(i: Incident, event_ids: list[str] | None = None) -> dict:
    d = {
        "incident_id": i.id,
        "source_alert_id": i.source_alert_id,
        "title": i.title,
        "description": i.description,
        "severity": i.severity,
        "confidence": i.confidence,
        "risk_score": i.risk_score,
        "status": i.status,
        "affected_user_id": i.affected_user_id,
        "created_by": i.created_by,
        "created_at": i.created_at.isoformat() if i.created_at else None,
    }
    if event_ids is not None:
        d["event_ids"] = event_ids
    return d


def _validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {ip!r}") from exc


def register_tools(mcp: FastMCP) -> None:
    # ------------------------------------------------------------------ read tools
    @mcp.tool()
    def search_security_logs(
        user_id: str | None = None,
        source_ip: str | None = None,
        endpoint_id: str | None = None,
        end_time: Annotated[str | None, Field(description="ISO-8601; defaults to now")] = None,
        hours_back: Annotated[int, Field(ge=1, le=720)] = 24,
        event_types: list[EventType] | None = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 200,
    ) -> dict:
        """Search normalised security events (auth, firewall, endpoint) for a user, source IP
        or endpoint within a time window ending at end_time. At least one filter is required."""
        if not (user_id or source_ip or endpoint_id):
            raise ValueError("provide user_id, source_ip or endpoint_id")
        if source_ip:
            source_ip = _validate_ip(source_ip)
        args = locals().copy()
        with guarded("search_security_logs", "read_logs", args, target=user_id or source_ip or endpoint_id):
            end = parse_ts(end_time) if end_time else datetime.now(UTC)
            stmt = select(SecurityEvent).where(
                SecurityEvent.tenant_id == _tenant(),
                SecurityEvent.timestamp.between(end - timedelta(hours=hours_back), end),
            )
            if user_id:
                stmt = stmt.where(SecurityEvent.user_id == user_id)
            if source_ip:
                stmt = stmt.where(SecurityEvent.source_ip == source_ip)
            if endpoint_id:
                stmt = stmt.where(SecurityEvent.endpoint_id == endpoint_id)
            if event_types:
                stmt = stmt.where(SecurityEvent.event_type.in_(event_types))
            with session_scope() as s:
                rows = s.scalars(stmt.order_by(SecurityEvent.timestamp.desc()).limit(limit)).all()
                events = [event_to_dict(r) for r in rows]
            return {"count": len(events), "events": events}

    @mcp.tool()
    def get_user_activity(
        user_id: str,
        as_of: Annotated[str | None, Field(description="ISO-8601; defaults to now")] = None,
        days: Annotated[int, Field(ge=1, le=90)] = 14,
    ) -> dict:
        """Behavioural baseline for a user: known IPs, locations, devices and login hours,
        computed from history ending 24h before as_of."""
        with guarded("get_user_activity", "read_users", {"user_id": user_id}, target=user_id):
            ts = parse_ts(as_of) if as_of else datetime.now(UTC)
            with session_scope() as s:
                u = s.scalar(select(Employee).where(Employee.id == user_id, Employee.tenant_id == _tenant()))
                rows = s.scalars(
                    select(SecurityEvent).where(
                        SecurityEvent.tenant_id == _tenant(),
                        SecurityEvent.user_id == user_id,
                        SecurityEvent.source == "auth",
                        SecurityEvent.timestamp.between(ts - timedelta(days=days), ts),
                    )
                ).all()
                events = [event_to_dict(r) for r in rows]
                user = (
                    {
                        "user_id": u.id,
                        "department": u.department,
                        "home_location": u.home_location,
                    }
                    if u
                    else None
                )
            return build_user_profile(user, events, ts, days)

    @mcp.tool()
    def get_endpoint_details(endpoint_id: str) -> dict:
        """Endpoint inventory record (hostname, owner, OS, segment, criticality)."""
        with guarded(
            "get_endpoint_details", "read_endpoints", {"endpoint_id": endpoint_id}, target=endpoint_id
        ):
            with session_scope() as s:
                ep = s.scalar(
                    select(Endpoint).where(Endpoint.id == endpoint_id, Endpoint.tenant_id == _tenant())
                )
                if ep is None:
                    return {"found": False, "endpoint_id": endpoint_id}
                return {
                    "found": True,
                    "endpoint_id": ep.id,
                    "hostname": ep.hostname,
                    "owner_user_id": ep.owner_user_id,
                    "os": ep.os,
                    "network_segment": ep.network_segment,
                    "criticality": ep.criticality,
                }

    @mcp.tool()
    def get_ip_reputation(ip_address: str) -> dict:
        """Look up an IP in the local threat-intelligence database. A match is evidence to
        investigate, not proof of compromise."""
        ip = _validate_ip(ip_address)
        with guarded("get_ip_reputation", "read_threat_intel", {"ip": ip}, target=ip):
            with session_scope() as s:
                row = s.scalar(select(ThreatIndicator).where(ThreatIndicator.ioc == ip))
                if row:
                    return {
                        "ip": ip,
                        "found": True,
                        "reputation": row.reputation,
                        "risk_score": row.risk_score,
                        "description": row.description,
                        "source": row.source,
                    }
            return {
                "ip": ip,
                "found": False,
                "reputation": "internal" if is_internal_ip(ip) else "unknown",
                "risk_score": 0,
            }

    @mcp.tool()
    def search_related_events(
        event_id: str, window_minutes: Annotated[int, Field(ge=1, le=1440)] = 60
    ) -> dict:
        """Events sharing the same user, source IP or endpoint within +/- window_minutes."""
        with guarded("search_related_events", "read_logs", {"event_id": event_id}, target=event_id):
            with session_scope() as s:
                e = s.scalar(
                    select(SecurityEvent).where(
                        SecurityEvent.event_id == event_id, SecurityEvent.tenant_id == _tenant()
                    )
                )
                if e is None:
                    return {"found": False, "count": 0, "events": []}
                keys = [
                    c == v
                    for c, v in (
                        (SecurityEvent.user_id, e.user_id),
                        (SecurityEvent.source_ip, e.source_ip),
                        (SecurityEvent.endpoint_id, e.endpoint_id),
                    )
                    if v
                ]
                w = timedelta(minutes=window_minutes)
                rows = s.scalars(
                    select(SecurityEvent)
                    .where(
                        SecurityEvent.tenant_id == _tenant(),
                        SecurityEvent.event_id != event_id,
                        SecurityEvent.timestamp.between(e.timestamp - w, e.timestamp + w),
                        or_(*keys),
                    )
                    .order_by(SecurityEvent.timestamp)
                    .limit(200)
                ).all()
                events = [event_to_dict(r) for r in rows]
            return {"found": True, "count": len(events), "events": events}

    @mcp.tool()
    def get_open_incidents(
        severity: Severity | None = None, limit: Annotated[int, Field(ge=1, le=100)] = 25
    ) -> dict:
        """Incidents that are not closed or dismissed, newest first."""
        with guarded("get_open_incidents", "read_incidents", {"severity": severity}):
            stmt = select(Incident).where(
                Incident.tenant_id == _tenant(), Incident.status.in_(["draft", "confirmed"])
            )
            if severity:
                stmt = stmt.where(Incident.severity == severity)
            with session_scope() as s:
                rows = s.scalars(stmt.order_by(Incident.created_at.desc()).limit(limit)).all()
                return {"count": len(rows), "incidents": [incident_to_dict(r) for r in rows]}

    @mcp.tool()
    def get_incident_details(incident_id: str) -> dict:
        """Full incident record including linked event IDs."""
        with guarded(
            "get_incident_details", "read_incidents", {"incident_id": incident_id}, target=incident_id
        ):
            with session_scope() as s:
                inc = s.scalar(
                    select(Incident).where(Incident.id == incident_id, Incident.tenant_id == _tenant())
                )
                if inc is None:
                    return {"found": False, "incident_id": incident_id}
                ids = s.scalars(
                    select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident_id)
                ).all()
                return {"found": True, **incident_to_dict(inc, list(ids))}

    # ------------------------------------------------------------------ write tools
    @mcp.tool()
    def create_security_incident(
        source_alert_id: str,
        title: Annotated[str, Field(min_length=5, max_length=255)],
        description: Annotated[str, Field(max_length=8000)],
        severity: Severity,
        confidence: Annotated[float, Field(ge=0, le=1)],
        risk_score: Annotated[int, Field(ge=0, le=100)],
        affected_user_id: str | None = None,
        event_ids: Annotated[list[str], Field(max_length=500)] = [],  # noqa: B006
    ) -> dict:
        """Create an incident for an alert. Idempotent per source_alert_id: retries return the
        existing incident. The AI agent role can only create status='draft' incidents."""
        args = {
            "source_alert_id": source_alert_id,
            "severity": severity,
            "risk_score": risk_score,
            "event_count": len(event_ids),
        }
        with guarded(
            "create_security_incident", "create_incident_draft", args, target=source_alert_id
        ) as role:
            status = "draft" if role == "ai_agent" else "confirmed"
            with session_scope() as s:
                stmt = (
                    insert(Incident)
                    .values(
                        id=str(uuid.uuid4()),
                        tenant_id=_tenant(),
                        source_alert_id=source_alert_id,
                        title=title,
                        description=description,
                        severity=severity,
                        confidence=confidence,
                        risk_score=risk_score,
                        status=status,
                        affected_user_id=affected_user_id,
                        created_by=role,
                    )
                    .on_conflict_do_nothing(constraint="uq_incident_alert")
                    .returning(Incident.id)
                )
                new_id = s.scalar(stmt)
                created = new_id is not None
                inc = s.scalar(
                    select(Incident).where(
                        Incident.tenant_id == _tenant(), Incident.source_alert_id == source_alert_id
                    )
                )
                if created and event_ids:
                    s.add_all(
                        [IncidentEvent(incident_id=inc.id, event_id=eid) for eid in dict.fromkeys(event_ids)]
                    )
                return {"created": created, **incident_to_dict(inc)}

    @mcp.tool()
    def update_incident_status(
        incident_id: str,
        status: Literal["confirmed", "dismissed", "closed"],
        comment: Annotated[str, Field(max_length=2000)] = "",
    ) -> dict:
        """Change incident status. Analyst roles only; the AI agent is denied."""
        perm = "close_incident" if status == "closed" else "update_incident"
        with guarded(
            "update_incident_status",
            perm,
            {"incident_id": incident_id, "status": status, "comment": comment},
            target=incident_id,
        ):
            with session_scope() as s:
                inc = s.scalar(
                    select(Incident).where(Incident.id == incident_id, Incident.tenant_id == _tenant())
                )
                if inc is None:
                    raise ValueError("incident not found")
                inc.status = status
                return incident_to_dict(inc)

    @mcp.tool()
    def search_security_policies(
        query: Annotated[str, Field(min_length=3, max_length=500)], k: Annotated[int, Field(ge=1, le=8)] = 4
    ) -> dict:
        """Semantic search over the security knowledge base (pgvector). Returns policy excerpts
        with document, version and section for citation."""
        from rag.retrieval import PolicyRetriever

        with guarded("search_security_policies", "search_policies", {"query": query}):
            docs = PolicyRetriever(k=k).invoke(query)
            return {"count": len(docs), "results": [{"content": d.page_content, **d.metadata} for d in docs]}


__all__ = ["register_tools", "ToolPermissionError"]
