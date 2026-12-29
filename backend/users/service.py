"""Rules for managing the people who sign in to an organization.

Every function takes the caller's database session, so the change and its audit row commit
together or not at all. Errors are plain exceptions; the API turns them into HTTP responses:

  UserNotFound      404   unknown id, malformed id, or somebody in another organization
  UserConflict      409   the change is not allowed right now
  InvalidUser       422   bad email or role
  InvalidSetupLink  404   unknown, used or expired link (never says which)

The organization always comes from the Principal, never from the request.
"""

import uuid
from datetime import UTC, datetime, timedelta

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import Select, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.auth.dependencies import Principal, active_memberships
from backend.auth.password import hash_password
from backend.auth.sessions import hash_token, new_token, revoke_all
from core.audit import write_audit
from core.config import get_settings
from core.models import ROLES, OrganizationMembership, PasswordSetupToken, User, UserSession


class UserNotFound(Exception):
    pass


class UserConflict(Exception):
    pass


class InvalidUser(ValueError):
    pass


class InvalidSetupLink(Exception):
    pass


# --------------------------------------------------------------------------- pure helpers
def member_status(user_active: bool, membership_active: bool, has_password: bool) -> str:
    if not (user_active and membership_active):
        return "deactivated"
    return "active" if has_password else "invited"


def escape_like(text: str) -> str:
    """Make % and _ match themselves in a LIKE pattern (used with escape="\\")."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def setup_url(token: str) -> str:
    """The token sits after '#', which browsers never send to a server, so it stays out of logs."""
    s = get_settings()
    base = s.console_url or s.frontend_origin.split(",")[0]
    return f"{base.strip().rstrip('/')}/#/setup?token={token}"


def _normalise_email(email: str) -> str:
    try:
        return validate_email(email.strip(), check_deliverability=False).normalized.lower()
    except EmailNotValidError as exc:
        raise InvalidUser("Invalid email address") from exc


def _check_role(role: str) -> None:
    if role not in ROLES:
        raise InvalidUser(f"Role must be one of: {', '.join(ROLES)}")


# --------------------------------------------------------------------------- queries
_LAST_SIGN_IN = (
    select(func.max(UserSession.created_at))
    .where(UserSession.user_id == User.id)
    .correlate(User)
    .scalar_subquery()
)

_STATUS_FILTERS = {
    "active": (User.is_active, OrganizationMembership.is_active, User.password_hash.is_not(None)),
    "invited": (User.is_active, OrganizationMembership.is_active, User.password_hash.is_(None)),
    "deactivated": (or_(~User.is_active, ~OrganizationMembership.is_active),),
}


def _members(organization_id: str) -> Select:
    return (
        select(OrganizationMembership, User)
        .join(User, User.id == OrganizationMembership.user_id)
        .where(OrganizationMembership.organization_id == organization_id)
    )


def _find(
    db: Session, principal: Principal, user_id: str, lock: bool = False
) -> tuple[OrganizationMembership, User]:
    """One member of the caller's organization. Anyone else is "not found", so ids cannot be probed."""
    try:
        user_id = str(uuid.UUID(user_id))
    except ValueError as exc:
        raise UserNotFound("User not found") from exc
    query = _members(principal.organization_id).where(User.id == user_id)
    if lock:  # populate_existing: use the values as they are after waiting for the lock
        query = query.with_for_update(of=OrganizationMembership).execution_options(populate_existing=True)
    row = db.execute(query).first()
    if row is None:
        raise UserNotFound("User not found")
    return row[0], row[1]


def _view(membership: OrganizationMembership, user: User, last_sign_in_at: datetime | None) -> dict:
    """The only user shape that leaves this module: never a hash or a token."""
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": membership.role,
        "status": member_status(user.is_active, membership.is_active, user.password_hash is not None),
        "member_since": membership.created_at,
        "last_sign_in_at": last_sign_in_at,
    }


def _view_one(db: Session, membership: OrganizationMembership, user: User) -> dict:
    return _view(membership, user, db.scalar(select(_LAST_SIGN_IN).where(User.id == user.id)))


def get_user(db: Session, principal: Principal, user_id: str) -> dict:
    return _view_one(db, *_find(db, principal, user_id))


def list_users(
    db: Session,
    principal: Principal,
    *,
    role: str | None = None,
    status: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    query = _members(principal.organization_id)
    if role:
        query = query.where(OrganizationMembership.role == role)
    if status:
        query = query.where(*_STATUS_FILTERS[status])
    if q:
        pattern = f"%{escape_like(q)}%"
        query = query.where(
            or_(User.email.ilike(pattern, escape="\\"), User.full_name.ilike(pattern, escape="\\"))
        )
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.execute(query.add_columns(_LAST_SIGN_IN).order_by(User.email).limit(limit).offset(offset))
    return {"items": [_view(*row) for row in rows], "total": total, "limit": limit, "offset": offset}


# --------------------------------------------------------------------------- guards
def lock_active_admins(db: Session, organization_id: str) -> set[str]:
    """User ids of the admins who can sign in, with their membership rows locked until commit.

    Invited admins do not count: they may never set a password. Without the lock, two admins
    demoting each other at the same moment would both see two admins and both succeed.
    """
    return set(
        db.scalars(
            select(OrganizationMembership.user_id)
            .join(User, User.id == OrganizationMembership.user_id)
            .where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.role == "admin",
                *_STATUS_FILTERS["active"],
            )
            .order_by(OrganizationMembership.id)  # same order everywhere, so waiters cannot deadlock
            .with_for_update(of=OrganizationMembership)
        )
    )


def ensure_not_last_admin(active_admins: set[str], user_id: str) -> None:
    if active_admins == {user_id}:
        raise UserConflict("The organization needs at least one active admin")


def _refuse_self(principal: Principal, user: User, message: str) -> None:
    if user.id == principal.user_id:
        raise UserConflict(message)


def _audit(db: Session, principal: Principal, action: str, user: User, details: dict | None = None) -> None:
    write_audit(
        actor=principal.actor,
        actor_role=principal.role,
        action=action,
        target=user.id,
        details=details,
        tenant_id=principal.tenant,
        actor_user_id=principal.user_id,
        session=db,
    )


# --------------------------------------------------------------------------- changes
def create_user(db: Session, principal: Principal, email: str, full_name: str | None, role: str) -> dict:
    """Create an invited user. The result holds the setup link, which cannot be shown again."""
    email = _normalise_email(email)
    _check_role(role)
    user = User(email=email, full_name=full_name, password_hash=None, is_active=True)
    try:
        with db.begin_nested():  # the unique index decides, so two simultaneous requests are safe
            db.add(user)
    except IntegrityError as exc:
        raise UserConflict("A user with this email already exists") from exc
    membership = OrganizationMembership(
        organization_id=principal.organization_id, user_id=user.id, role=role, is_active=True
    )
    db.add(membership)
    db.flush()
    _audit(db, principal, "user.created", user, {"role": role})
    link = _issue_link(db, principal, user)
    return {
        "user": _view_one(db, membership, user),
        "setup_url": link["setup_url"],
        "setup_expires_at": link["setup_expires_at"],
    }


def update_user(db: Session, principal: Principal, user_id: str, changes: dict) -> dict:
    """`changes` holds only the fields the caller sent: role and/or full_name."""
    unknown = changes.keys() - {"role", "full_name"}
    if unknown:
        raise InvalidUser(f"Cannot change: {', '.join(sorted(unknown))}")
    if "role" in changes:
        _check_role(changes["role"])
    admins = lock_active_admins(db, principal.organization_id)
    membership, user = _find(db, principal, user_id, lock=True)

    if "role" in changes and changes["role"] != membership.role:
        old, new = membership.role, changes["role"]
        _refuse_self(principal, user, "You cannot change your own role")
        if new != "admin":
            ensure_not_last_admin(admins, user.id)
        membership.role = new
        _audit(db, principal, "membership.role.changed", user, {"from": old, "to": new})
    if "full_name" in changes and changes["full_name"] != user.full_name:
        user.full_name = changes["full_name"]
        _audit(db, principal, "user.updated", user, {"fields": ["full_name"]})
    db.flush()
    return _view_one(db, membership, user)


def deactivate_user(db: Session, principal: Principal, user_id: str) -> dict:
    """Switch the membership off, cancel unused setup links and end every session."""
    admins = lock_active_admins(db, principal.organization_id)
    membership, user = _find(db, principal, user_id, lock=True)
    _refuse_self(principal, user, "You cannot deactivate yourself")
    ensure_not_last_admin(admins, user.id)
    if membership.is_active:
        membership.is_active = False
        _cancel_links(db, user.id)
        _audit(db, principal, "user.deactivated", user, {"sessions_revoked": revoke_all(db, user.id)})
        db.flush()
    return _view_one(db, membership, user)


def activate_user(db: Session, principal: Principal, user_id: str) -> dict:
    """Undo a deactivation. Does not touch users.is_active, the global switch."""
    membership, user = _find(db, principal, user_id, lock=True)
    if not membership.is_active:
        membership.is_active = True
        _audit(db, principal, "user.activated", user)
        db.flush()
    return _view_one(db, membership, user)


def revoke_user_sessions(db: Session, principal: Principal, user_id: str) -> int:
    _, user = _find(db, principal, user_id)
    count = revoke_all(db, user.id)
    _audit(db, principal, "user.sessions.revoked", user, {"sessions_revoked": count})
    return count


# --------------------------------------------------------------------------- setup links
def _cancel_links(db: Session, user_id: str) -> None:
    db.execute(
        delete(PasswordSetupToken).where(
            PasswordSetupToken.user_id == user_id, PasswordSetupToken.used_at.is_(None)
        )
    )


def _issue_link(db: Session, principal: Principal, user: User) -> dict:
    """The raw token exists only in the returned URL; the database gets its hash."""
    _cancel_links(db, user.id)
    token = new_token()
    purpose = "reset" if user.password_hash else "invite"
    expires_at = datetime.now(UTC) + timedelta(hours=get_settings().setup_link_ttl_hours)
    db.add(
        PasswordSetupToken(
            user_id=user.id,
            token_hash=hash_token(token),
            purpose=purpose,
            created_by_user_id=principal.user_id,
            expires_at=expires_at,
        )
    )
    _audit(db, principal, "user.setup_link.issued", user, {"purpose": purpose})
    return {"setup_url": setup_url(token), "setup_expires_at": expires_at, "purpose": purpose}


def issue_setup_link(db: Session, principal: Principal, user_id: str) -> dict:
    membership, user = _find(db, principal, user_id, lock=True)  # lock: one live link per user
    if not (user.is_active and membership.is_active):
        raise UserConflict("This user is deactivated")
    # A password works in every organization. Without this check, an admin here could set it
    # and then sign in to the user's other organizations as them.
    elsewhere = select(OrganizationMembership.id).where(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.organization_id != principal.organization_id,
    )
    if db.scalar(elsewhere.limit(1)):
        raise UserConflict("This user also belongs to another organization")
    return _issue_link(db, principal, user)


def _find_link(db: Session, token: str, ip: str | None) -> tuple[PasswordSetupToken, User]:
    """The live link for a raw token, locked so it can only be used once."""
    row = db.execute(
        select(PasswordSetupToken, User)
        .join(User, User.id == PasswordSetupToken.user_id)
        .where(
            PasswordSetupToken.token_hash == hash_token(token),
            PasswordSetupToken.used_at.is_(None),
            PasswordSetupToken.expires_at > datetime.now(UTC),
            User.is_active,
        )
        .with_for_update(of=PasswordSetupToken)
    ).first()
    if row is None or not active_memberships(db, row[1].id):
        # no session=: this row must survive the rollback that the exception causes
        write_audit(actor="anonymous", actor_role=None, action="auth.setup_link.invalid",
                    success=False, details={"ip": ip})  # fmt: skip
        raise InvalidSetupLink("This link is invalid or has expired")
    return row[0], row[1]


def inspect_setup_link(db: Session, token: str, ip: str | None) -> dict:
    link, user = _find_link(db, token, ip)
    return {"email": user.email, "purpose": link.purpose, "expires_at": link.expires_at}


def set_password(db: Session, token: str, password: str, ip: str | None) -> None:
    """Use a setup link. A weak password raises WeakPassword and leaves the link usable."""
    link, user = _find_link(db, token, ip)
    user.password_hash = hash_password(password)
    link.used_at = datetime.now(UTC)
    revoke_all(db, user.id)
    membership, org = active_memberships(db, user.id)[0]
    write_audit(actor=f"user:{user.email}", actor_role=membership.role, action="auth.password.set",
                target=user.id, details={"ip": ip}, tenant_id=org.slug, actor_user_id=user.id,
                session=db)  # fmt: skip
