"""Server-side sessions stored in PostgreSQL.

The browser holds a random token in an HttpOnly cookie; the database holds only its SHA-256
hash. A stolen database dump therefore cannot be replayed as a login.

Lifetimes: absolute (session_ttl_hours, e.g. 8h) AND idle (session_idle_minutes, e.g. 30m).
"""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.config import get_settings
from core.models import User, UserSession

LAST_SEEN_WRITE_EVERY = timedelta(minutes=1)  # throttle: not one UPDATE per request


def new_token() -> str:
    return secrets.token_urlsafe(32)  # 256 bits of randomness


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(db: Session, user: User, ip: str | None, user_agent: str | None) -> tuple[str, str]:
    """Returns (session_token, csrf_token). Both raw values leave this function only via cookies."""
    s, now = get_settings(), datetime.now(UTC)
    token, csrf = new_token(), new_token()
    db.add(
        UserSession(
            user_id=user.id,
            token_hash=hash_token(token),
            csrf_token_hash=hash_token(csrf),
            created_at=now,
            expires_at=now + timedelta(hours=s.session_ttl_hours),
            last_seen_at=now,
            ip_address=ip,
            user_agent=(user_agent or "")[:300] or None,
        )
    )
    return token, csrf


def resolve_session(db: Session, token: str | None) -> tuple[UserSession, User] | None:
    """The session and user for a cookie value, or None if missing/expired/idle/revoked/inactive."""
    if not token or len(token) > 100:
        return None
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.token_hash == hash_token(token))
    ).first()
    if row is None:
        return None
    sess, user = row
    now = datetime.now(UTC)
    idle_limit = timedelta(minutes=get_settings().session_idle_minutes)
    if sess.revoked_at or sess.expires_at <= now or not user.is_active:
        return None
    if sess.last_seen_at and now - sess.last_seen_at > idle_limit:
        return None
    if not sess.last_seen_at or now - sess.last_seen_at > LAST_SEEN_WRITE_EVERY:
        sess.last_seen_at = now
    return sess, user


def revoke(db: Session, session_id: str) -> None:
    db.execute(update(UserSession).where(UserSession.id == session_id).values(revoked_at=datetime.now(UTC)))


def revoke_all(db: Session, user_id: str) -> int:
    res = db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    return res.rowcount
