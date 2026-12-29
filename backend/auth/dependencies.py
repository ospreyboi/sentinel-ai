"""get_principal(): turn a request's session cookie into an authenticated Principal.

For every protected request (blueprint 6.3):
  1. read the session cookie          5. check the user is still active
  2. hash it                          6. load CURRENT active memberships (role changes apply at once)
  3. find the session row             7. pick the organization (X-Organization header or default)
  4. check expiry, idle time, revoke  8. for state-changing requests: Origin + CSRF checks

The organization ALWAYS comes from the user's memberships, never from the request body.
"""

from dataclasses import dataclass

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.auth.sessions import hash_token, resolve_session
from core.config import get_settings
from core.database import session_scope
from core.models import Organization, OrganizationMembership
from core.security import APPROVAL_LIMITS, USER_PERMISSIONS, constant_time_equals

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass(frozen=True)
class Principal:
    user_id: str
    email: str
    full_name: str | None
    session_id: str
    organization_id: str
    tenant: str  # organizations.slug == tenant_id on every data row
    organization_name: str
    role: str

    @property
    def permissions(self) -> set[str]:
        return USER_PERMISSIONS.get(self.role, set())

    @property
    def can_approve_severities(self) -> list[str]:
        order = ["low", "medium", "high", "critical"]
        return [s for s in order if s in APPROVAL_LIMITS.get(self.role, set())]

    @property
    def actor(self) -> str:
        return f"user:{self.email}"


def allowed_origins() -> set[str]:
    return {o.strip().rstrip("/") for o in get_settings().frontend_origin.split(",") if o.strip()}


def check_origin(request: Request) -> None:
    """Browsers send Origin on POST. A missing or foreign Origin means a cross-site request."""
    origin = (request.headers.get("origin") or "").rstrip("/")
    if origin not in allowed_origins():
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Origin not allowed")


def _unauthenticated() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Not signed in or session expired")


def active_memberships(db: Session, user_id: str) -> list[tuple[OrganizationMembership, Organization]]:
    """The organizations this user may use now, oldest first. Deactivated memberships do not count."""
    rows = db.execute(
        select(OrganizationMembership, Organization)
        .join(Organization, Organization.id == OrganizationMembership.organization_id)
        .where(OrganizationMembership.user_id == user_id, OrganizationMembership.is_active.is_(True))
        .order_by(OrganizationMembership.created_at)
    )
    return [(membership, org) for membership, org in rows]


def get_principal(request: Request) -> Principal:
    s = get_settings()
    token = request.cookies.get(s.session_cookie_name)
    with session_scope() as db:
        found = resolve_session(db, token)
        if found is None:
            raise _unauthenticated()
        sess, user = found

        if request.method not in SAFE_METHODS:  # CSRF protection for cookie-authenticated writes
            check_origin(request)
            sent = request.headers.get("x-csrf-token", "")
            if not sent or not constant_time_equals(hash_token(sent), sess.csrf_token_hash):
                raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF check failed")

        memberships = active_memberships(db, user.id)
        if not memberships:
            raise _unauthenticated()
        wanted = request.headers.get("x-organization")
        chosen = next((m for m in memberships if m[1].slug == wanted), None) if wanted else memberships[0]
        if chosen is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Not a member of that organization")
        membership, org = chosen
        principal = Principal(
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            session_id=sess.id,
            organization_id=org.id,
            tenant=org.slug,
            organization_name=org.name,
            role=membership.role,
        )
    request.state.principal = principal
    return principal
