"""Write audit records. Used by the MCP server (tool calls), the backend (sign-in, decisions)
and the website sensor.

Rules (Milestone 1 blueprint, section 9):
  * never record passwords, tokens or cookies: `redact()` masks sensitive keys
  * when auditing a sensitive change, pass `session=` so the audit row commits in the SAME
    transaction as the change (both happen, or neither does)
  * timestamps are UTC (database default now())
  * every record carries the request id of the HTTP request that caused it
"""

import logging
from contextvars import ContextVar
from typing import Any

from sqlalchemy.orm import Session

from core.config import get_settings
from core.models import AuditLog

log = logging.getLogger("sentinel.audit")

# Set per HTTP request by backend middleware; lets every audit row link back to one request.
request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

_SENSITIVE_KEYS = {
    "password", "token", "secret", "api_key", "authorization", "cookie",
    "csrf_token", "session", "password_hash", "token_hash",
}  # fmt: skip


def redact(value: Any) -> Any:
    """Recursively mask sensitive keys and truncate long strings before logging."""
    if isinstance(value, dict):
        return {k: ("***" if k.lower() in _SENSITIVE_KEYS else redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value[:50]]
    if isinstance(value, str) and len(value) > 500:
        return value[:500] + "…"
    return value


def write_audit(
    *,
    actor: str,
    actor_role: str | None,
    action: str,
    target: str | None = None,
    success: bool = True,
    latency_ms: float | None = None,
    details: dict | None = None,
    tenant_id: str | None = None,
    actor_user_id: str | None = None,
    session: Session | None = None,
) -> None:
    record = AuditLog(
        tenant_id=tenant_id or get_settings().tenant_id,
        actor=actor[:80],
        actor_role=actor_role,
        action=action,
        target=target[:120] if target else None,
        success=success,
        latency_ms=latency_ms,
        details=redact(details or {}),
        actor_user_id=actor_user_id,
        request_id=request_id_var.get(),
    )
    if session is not None:  # same transaction as the caller's change
        session.add(record)
        return

    from core.database import session_scope  # local import keeps unit tests DB-free

    try:
        with session_scope() as s:
            s.add(record)
    except Exception:  # pragma: no cover
        log.exception("AUDIT WRITE FAILED action=%s actor=%s", action, actor)
