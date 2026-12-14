"""Per-tool authorisation + audit, enforced server-side for every MCP call."""

import time
from collections.abc import Iterator
from contextlib import contextmanager

from mcp.server.auth.middleware.auth_context import get_access_token

from core.audit import write_audit
from core.security import can
from mcp_server.config import ROLE_SCOPE_PREFIX


class ToolPermissionError(PermissionError):
    pass


def caller() -> tuple[str, str]:
    """(client_id, role) of the authenticated caller. The bearer middleware has already
    rejected unauthenticated HTTP requests; this is the second line of defence."""
    token = get_access_token()
    if token is None:
        raise ToolPermissionError("unauthenticated")
    roles = [s.removeprefix(ROLE_SCOPE_PREFIX) for s in token.scopes if s.startswith(ROLE_SCOPE_PREFIX)]
    if len(roles) != 1:
        raise ToolPermissionError("token must carry exactly one role")
    return token.client_id, roles[0]


@contextmanager
def guarded(tool: str, permission: str, args: dict, target: str | None = None) -> Iterator[str]:
    """Usage:
        with guarded("get_ip_reputation", "read_threat_intel", {"ip": ip}) as role:
            ...
    Denied calls and failures are audited too."""
    client_id, role = caller()
    start = time.perf_counter()
    if not can(role, permission):
        write_audit(
            actor=f"mcp:{client_id}",
            actor_role=role,
            action=f"tool:{tool}",
            target=target,
            success=False,
            details={"args": args, "denied": f"missing permission '{permission}'"},
        )
        raise ToolPermissionError(f"role '{role}' may not call {tool}")
    ok, err = True, None
    try:
        yield role
    except Exception as exc:
        ok, err = False, f"{type(exc).__name__}: {exc}"
        raise
    finally:
        write_audit(
            actor=f"mcp:{client_id}",
            actor_role=role,
            action=f"tool:{tool}",
            target=target,
            success=ok,
            latency_ms=round((time.perf_counter() - start) * 1000, 2),
            details={"args": args, **({"error": err} if err else {})},
        )
