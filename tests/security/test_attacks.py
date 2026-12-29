"""The attacks Milestone 1 is built to stop. Each test names the attack it simulates."""

import json

from sqlalchemy import select, text

from core.database import engine, session_scope
from core.models import AuditLog
from tests.db import ORIGIN, PASSWORD, login, make_user, unsafe_headers

ALERT = {"alert_id": "S-1", "alert_type": "impossible_travel", "user_id": "U1042",
         "timestamp": "2026-12-01T10:00:00Z"}  # fmt: skip


# --- account enumeration -----------------------------------------------------------------
def test_same_error_for_unknown_email_and_wrong_password(client, unique_email):
    email = unique_email("enum")
    make_user(email, "viewer")
    a = client.post("/api/auth/login", json={"email": email, "password": "Wrong-Pass-123"}, headers=ORIGIN)
    b = client.post("/api/auth/login", json={"email": "ghost@nowhere.test", "password": "Wrong-Pass-123"},
                    headers=ORIGIN)  # fmt: skip
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json() == {"detail": "Invalid email or password"}


def test_inactive_account_looks_like_a_wrong_password(client, unique_email):
    email = unique_email("inactive")
    make_user(email, "viewer", active=False)
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=ORIGIN)
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"


# --- brute force ---------------------------------------------------------------------------
def test_login_is_throttled_after_repeated_failures(client, unique_email):
    email = unique_email("brute")
    make_user(email, "viewer")
    for _ in range(5):
        client.post("/api/auth/login", json={"email": email, "password": "Wrong-Pass-123"}, headers=ORIGIN)
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=ORIGIN)
    assert r.status_code == 429  # even the right password is refused while throttled
    with session_scope() as s:
        assert s.scalar(select(AuditLog).where(AuditLog.action == "auth.login.throttled"))


# --- CSRF ----------------------------------------------------------------------------------
def test_unsafe_request_without_csrf_token_is_refused(client, unique_email):
    email = unique_email("csrf")
    make_user(email, "analyst")
    login(client, email)
    assert client.post("/api/alerts", json=ALERT, headers=ORIGIN).status_code == 403


def test_wrong_csrf_token_is_refused(client, unique_email):
    email = unique_email("csrf2")
    make_user(email, "analyst")
    login(client, email)
    assert (
        client.post("/api/alerts", json=ALERT, headers=ORIGIN | {"X-CSRF-Token": "guess"}).status_code == 403
    )


def test_foreign_origin_is_refused_even_with_the_token(client, unique_email):
    email = unique_email("origin")
    make_user(email, "analyst")
    csrf = login(client, email)
    r = client.post(
        "/api/alerts", json=ALERT, headers={"Origin": "https://evil.example", "X-CSRF-Token": csrf}
    )
    assert r.status_code == 403


def test_csrf_token_from_another_session_is_refused(client, other_client, unique_email):
    a, b = unique_email("ca"), unique_email("cb")
    make_user(a, "analyst")
    make_user(b, "analyst")
    login(client, a)
    csrf_b = login(other_client, b)
    assert client.post("/api/alerts", json=ALERT, headers=unsafe_headers(csrf_b)).status_code == 403


def test_login_from_a_foreign_origin_is_refused(client, unique_email):
    email = unique_email("lo")
    make_user(email, "viewer")
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD},
                    headers={"Origin": "https://evil.example"})  # fmt: skip
    assert r.status_code == 403


# --- privilege escalation ------------------------------------------------------------------
def test_viewer_cannot_submit_or_decide_and_is_audited(client, unique_email):
    email = unique_email("esc")
    make_user(email, "viewer")
    csrf = login(client, email)
    assert client.post("/api/alerts", json=ALERT, headers=unsafe_headers(csrf)).status_code == 403
    r = client.post(
        "/api/investigations/x/decision", json={"decision": "approve"}, headers=unsafe_headers(csrf)
    )
    assert r.status_code == 403
    with session_scope() as s:
        denied = s.scalars(select(AuditLog).where(AuditLog.action == "authz.access.denied")).all()
    assert len(denied) == 2


def test_role_cannot_be_set_through_the_api(client, unique_email):
    email = unique_email("self")
    make_user(email, "viewer")
    csrf = login(client, email)
    client.post("/api/auth/me", json={"role": "admin"}, headers=unsafe_headers(csrf))
    assert client.get("/api/auth/me").json()["role"] == "viewer"


def test_there_is_no_public_registration_or_bootstrap_endpoint(client):
    paths = {getattr(r, "path", "") for r in client.app.routes}
    assert not any(p for p in paths if "register" in p or "signup" in p or "first-admin" in p)


# --- forged / tampered sessions ------------------------------------------------------------
def test_forged_session_cookie_is_rejected(client):
    client.cookies.set("sentinel_session", "A" * 43)
    assert client.get("/api/auth/me").status_code == 401


# --- sensitive data --------------------------------------------------------------------------
def test_no_secrets_in_audit_log(client, unique_email):
    email = unique_email("leak")
    make_user(email, "analyst")
    client.post("/api/auth/login", json={"email": email, "password": "Wrong-Pass-123"}, headers=ORIGIN)
    csrf = login(client, email)
    token = client.cookies.get("sentinel_session")
    client.post("/api/auth/logout", headers=unsafe_headers(csrf))
    with engine.connect() as c:
        dump = json.dumps([list(map(str, r)) for r in c.execute(text("SELECT * FROM audit_logs"))])
    for secret in (PASSWORD, "Wrong-Pass-123", token, csrf):
        assert secret not in dump, f"leaked into audit_logs: {secret[:6]}…"
    with session_scope() as s:  # a failed login is stored pseudonymously, without the typed email
        failure = s.scalar(select(AuditLog).where(AuditLog.action == "auth.login.failure"))
    assert failure.actor == "anonymous" and email not in json.dumps(failure.details)


def test_password_hash_never_leaves_the_api(client, unique_email):
    email = unique_email("ph")
    make_user(email, "admin")
    login(client, email)
    assert "argon2" not in client.get("/api/auth/me").text


def test_audit_log_is_append_only(client, unique_email):
    email = unique_email("ao")
    make_user(email, "viewer")
    login(client, email)
    import pytest
    from sqlalchemy.exc import DBAPIError

    with pytest.raises(DBAPIError), engine.begin() as c:
        c.execute(text("UPDATE audit_logs SET success = true"))
    with pytest.raises(DBAPIError), engine.begin() as c:
        c.execute(text("DELETE FROM audit_logs"))
