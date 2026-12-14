"""Write audit records. Used by the MCP server (tool calls) and backend (analyst actions)."""

import logging
from typing import Any

from core.config import get_settings
from core.models import AuditLog

log = logging.getLogger("sentinel.audit")

_SENSITIVE_KEYS = {"password", "token", "secret", "api_key", "authorization", "cookie"}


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
) -> None:
    """Best-effort: an audit failure is logged loudly but never crashes the caller's request."""
    from core.database import session_scope  # local import keeps unit tests DB-free

    try:
        with session_scope() as s:
            s.add(
                AuditLog(
                    tenant_id=tenant_id or get_settings().tenant_id,
                    actor=actor,
                    actor_role=actor_role,
                    action=action,
                    target=target,
                    success=success,
                    latency_ms=latency_ms,
                    details=redact(details or {}),
                )
            )
    except Exception:  # pragma: no cover
        log.exception("AUDIT WRITE FAILED action=%s actor=%s", action, actor)
