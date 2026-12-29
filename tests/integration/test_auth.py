"""Login, current user, logout, logout-all, sessions."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update

from core.database import session_scope
from core.models import AuditLog, User, UserSession
from tests.db import ORIGIN, PASSWORD, login, make_user, unsafe_headers


def test_login_sets_httponly_session_and_readable_csrf_cookie(client, unique_email):
    email = unique_email("analyst")
    make_user(email, "analyst")
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=ORIGIN)
    assert r.status_code == 200
    cookies = r.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("sentinel_session="))
    csrf = next(c for c in cookies if c.startswith("sentinel_csrf="))
    assert "HttpOnly" in session and "SameSite=lax" in session
    assert "HttpOnly" not in csrf  # the front-end must read it
    assert r.headers["cache-control"] == "no-store"
    assert "token" not in r.json() and "password" not in r.text


def test_email_is_case_insensitive(client, unique_email):
    email = unique_email("case")
    make_user(email, "viewer")
    login(client, email.upper())


def test_me_returns_role_org_and_permissions(client, unique_email):
    email = unique_email("viewer")
    make_user(email, "viewer")
    login(client, email)
    me = client.get("/api/auth/me").json()
    assert me["email"] == email
    assert me["role"] == "viewer"
    assert me["organization"]["slug"] == "acme"
    assert "investigate" not in me["permissions"]
    assert me["can_approve_severities"] == []


def test_only_hashes_are_stored(client, unique_email):
    email = unique_email("hash")
    make_user(email, "viewer")
    csrf = login(client, email)
    token = client.cookies.get("sentinel_session")
    with session_scope() as s:
        row = s.scalar(select(UserSession))
        assert row.token_hash != token and len(row.token_hash) == 64
        assert row.csrf_token_hash != csrf


def test_logout_revokes_the_session_server_side(client, unique_email):
    email = unique_email("out")
    make_user(email, "viewer")
    csrf = login(client, email)
    stolen = client.cookies.get("sentinel_session")
    assert client.post("/api/auth/logout", headers=unsafe_headers(csrf)).status_code == 204
    client.cookies.set("sentinel_session", stolen)  # replaying the old cookie must not work
    assert client.get("/api/auth/me").status_code == 401


def test_logout_all_ends_every_session(client, other_client, unique_email):
    email = unique_email("all")
    make_user(email, "analyst")
    csrf = login(client, email)
    login(other_client, email)
    assert other_client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout-all", headers=unsafe_headers(csrf)).status_code == 204
    assert other_client.get("/api/auth/me").status_code == 401
    with session_scope() as s:
        assert s.scalar(select(AuditLog).where(AuditLog.action == "auth.sessions.revoked_all"))


def test_deactivated_user_loses_access_immediately(client, unique_email):
    email = unique_email("gone")
    uid = make_user(email, "analyst")
    login(client, email)
    with session_scope() as s:
        s.execute(update(User).where(User.id == uid).values(is_active=False))
    assert client.get("/api/auth/me").status_code == 401


def test_expired_session_is_rejected(client, unique_email):
    email = unique_email("exp")
    make_user(email, "viewer")
    login(client, email)
    with session_scope() as s:
        s.execute(update(UserSession).values(
            expires_at=datetime.now(UTC) - timedelta(seconds=1),
            created_at=datetime.now(UTC) - timedelta(hours=9)))  # fmt: skip
    assert client.get("/api/auth/me").status_code == 401


def test_idle_session_is_rejected(client, unique_email):
    email = unique_email("idle")
    make_user(email, "viewer")
    login(client, email)
    with session_scope() as s:
        s.execute(update(UserSession).values(last_seen_at=datetime.now(UTC) - timedelta(minutes=31)))
    assert client.get("/api/auth/me").status_code == 401


def test_user_without_membership_cannot_sign_in(client, unique_email):
    from backend.auth.password import hash_password

    email = unique_email("orphan")
    with session_scope() as s:
        s.add(User(email=email, full_name="x", password_hash=hash_password(PASSWORD), is_active=True))
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=ORIGIN)
    assert r.status_code == 401


def test_health_endpoints(client):
    assert client.get("/health/live").json() == {"status": "ok"}
    assert client.get("/health/ready").status_code == 200


def test_every_response_has_a_request_id(client):
    r = client.get("/health/live", headers={"X-Request-ID": "abc12345-req"})
    assert r.headers["x-request-id"] == "abc12345-req"
    assert len(client.get("/health/live", headers={"X-Request-ID": "bad id!"}).headers["x-request-id"]) == 32
