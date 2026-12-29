"""require(permission): a FastAPI dependency that returns the Principal or raises 403.

Usage:
    @router.post("/alerts")
    def submit(..., principal: Principal = Depends(require("investigate"))): ...

Denials are written to the audit log as `authz.access.denied`.
Frontend route guards are only cosmetic; THIS is the security control.
"""

from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status

from backend.auth.dependencies import Principal, get_principal
from core.audit import write_audit
from core.security import can


def require(permission: str) -> Callable[..., Principal]:
    def dependency(request: Request, principal: Principal = Depends(get_principal)) -> Principal:
        if not can(principal.role, permission):
            write_audit(
                actor=principal.actor,
                actor_role=principal.role,
                action="authz.access.denied",
                target=f"{request.method} {request.url.path}",
                success=False,
                details={"missing_permission": permission},
                tenant_id=principal.tenant,
                actor_user_id=principal.user_id,
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions")
        return principal

    return dependency
