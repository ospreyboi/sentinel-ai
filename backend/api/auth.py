"""Sign-in endpoints (blueprint section 7).

  POST /api/auth/login        email + password -> session cookie + CSRF cookie
  GET  /api/auth/me           who am I, which organization, which role
  POST /api/auth/logout       revoke this session
  POST /api/auth/logout-all   revoke every session of this user
  GET  /api/auth/options      public: is demo mode on (for the sign-in page)

No public registration: the first admin is created with `python -m scripts.users create-admin`.
"""

import hashlib
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from backend.auth.dependencies import Principal, check_origin, get_principal
from backend.auth.password import MAX_LENGTH, verify_password
from backend.auth.sessions import create_session, revoke, revoke_all
from core.audit import write_audit
from core.config import get_settings
from core.database import session_scope
from core.models import AuditLog, Organization, OrganizationMembership, User

router = APIRouter(prefix="/api/auth", tags=["auth"])
INVALID = "Invalid email or password"  # same message whether the email exists or not
DEMO_ACCOUNTS = [("admin", "admin@demo.sentinel"), ("analyst", "analyst@demo.sentinel"),
                 ("viewer", "viewer@demo.sentinel")]  # fmt: skip


class LoginIn(BaseModel):
    # Plain string on purpose: strict email validation would answer 422 for some addresses and
    # 401 for others, a difference an attacker could use. Anything unknown is simply "invalid".
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=MAX_LENGTH)


def _email_id(email: str) -> str:
    """Pseudonymous identifier for failed logins: lets us throttle and investigate
    without storing which email addresses people typed (blueprint section 9)."""
    return hashlib.sha256(email.encode()).hexdigest()[:16]


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _throttled(email_id: str, ip: str | None) -> bool:
    """PostgreSQL-backed limiter: count recent failures for this email OR this IP."""
    s = get_settings()
    since = datetime.now(UTC) - timedelta(minutes=s.login_window_minutes)
    conds = [AuditLog.details["email_id"].as_string() == email_id]
    if ip:
        conds.append(AuditLog.details["ip"].as_string() == ip)
    with session_scope() as db:
        failures = db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.action == "auth.login.failure", AuditLog.created_at >= since, or_(*conds))
        )
    return failures >= s.login_max_failures


def _set_cookies(response: Response, token: str, csrf: str) -> None:
    s = get_settings()
    common = {"secure": s.cookie_secure, "samesite": s.cookie_samesite, "path": "/",
              "max_age": s.session_ttl_hours * 3600}  # fmt: skip
    response.set_cookie(s.session_cookie_name, token, httponly=True, **common)  # JS can never read it
    response.set_cookie(s.csrf_cookie_name, csrf, httponly=False, **common)  # JS echoes it in X-CSRF-Token


def _clear_cookies(response: Response) -> None:
    s = get_settings()
    for name in (s.session_cookie_name, s.csrf_cookie_name):
        response.delete_cookie(name, path="/", secure=s.cookie_secure, samesite=s.cookie_samesite)


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response) -> dict:
    check_origin(request)  # login CSRF: only our own front-end may post credentials
    response.headers["Cache-Control"] = "no-store"
    email, ip = body.email.strip().lower(), _client_ip(request)
    eid = _email_id(email)
    tenant_default = get_settings().tenant_id

    if _throttled(eid, ip):
        write_audit(actor="anonymous", actor_role=None, action="auth.login.throttled", success=False,
                    details={"email_id": eid, "ip": ip}, tenant_id=tenant_default)  # fmt: skip
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many failed attempts. Try again later")

    with session_scope() as db:
        user = db.scalar(select(User).where(func.lower(User.email) == email))
        ok = verify_password(body.password, user.password_hash if user else None)
        membership = None
        if ok and user and user.is_active:
            membership = db.execute(
                select(OrganizationMembership, Organization)
                .join(Organization, Organization.id == OrganizationMembership.organization_id)
                .where(OrganizationMembership.user_id == user.id)
                .order_by(OrganizationMembership.created_at)
            ).first()
        if membership is None:
            write_audit(actor="anonymous", actor_role=None, action="auth.login.failure", success=False,
                        details={"email_id": eid, "ip": ip}, tenant_id=tenant_default)  # fmt: skip
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID)

        m, org = membership
        token, csrf = create_session(db, user, ip, request.headers.get("user-agent"))
        write_audit(actor=f"user:{user.email}", actor_role=m.role, action="auth.login.success",
                    target="session", details={"ip": ip}, tenant_id=org.slug, actor_user_id=user.id,
                    session=db)  # fmt: skip
        result = {
            "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "is_active": True},
            "organization": {"id": org.id, "name": org.name, "slug": org.slug},
            "role": m.role,
            "csrf_token": csrf,
        }
    _set_cookies(response, token, csrf)
    return result


@router.get("/me")
def me(response: Response, principal: Principal = Depends(get_principal)) -> dict:
    response.headers["Cache-Control"] = "no-store"
    with session_scope() as db:
        rows = db.execute(
            select(OrganizationMembership.role, Organization)
            .join(Organization, Organization.id == OrganizationMembership.organization_id)
            .where(OrganizationMembership.user_id == principal.user_id)
        ).all()
        memberships = [{"organization_id": o.id, "organization_name": o.name, "slug": o.slug, "role": r}
                       for r, o in rows]  # fmt: skip
    return {
        "id": principal.user_id,
        "email": principal.email,
        "full_name": principal.full_name,
        "is_active": True,
        "organization": {
            "id": principal.organization_id,
            "name": principal.organization_name,
            "slug": principal.tenant,
        },  # fmt: skip
        "role": principal.role,
        "permissions": sorted(principal.permissions),
        "can_approve_severities": principal.can_approve_severities,
        "memberships": memberships,
    }


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response, principal: Principal = Depends(get_principal)) -> Response:
    with session_scope() as db:
        revoke(db, principal.session_id)
        write_audit(actor=principal.actor, actor_role=principal.role, action="auth.logout", target="session",
                    tenant_id=principal.tenant, actor_user_id=principal.user_id, session=db)  # fmt: skip
    _clear_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
def logout_all(response: Response, principal: Principal = Depends(get_principal)) -> Response:
    with session_scope() as db:
        n = revoke_all(db, principal.user_id)
        write_audit(actor=principal.actor, actor_role=principal.role, action="auth.sessions.revoked_all",
                    details={"sessions_revoked": n}, tenant_id=principal.tenant,
                    actor_user_id=principal.user_id, session=db)  # fmt: skip
    _clear_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/options")
def options() -> dict:
    """Public. In demo mode the sign-in page lists the demo accounts (synthetic data only)."""
    s = get_settings()
    if not s.demo_mode:
        return {"demo_mode": False}
    return {"demo_mode": True, "demo_password": s.demo_password,
            "demo_accounts": [{"role": r, "email": e} for r, e in DEMO_ACCOUNTS]}  # fmt: skip
