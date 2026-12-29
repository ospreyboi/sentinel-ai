"""The user service against a real database: locking, setup links, isolation.

The HTTP side (roles, CSRF, request validation) is tested with the API.
"""

import threading
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from backend.auth.dependencies import Principal
from backend.auth.password import WeakPassword
from backend.users import service
from core.database import session_scope
from core.models import AuditLog, Organization, OrganizationMembership, PasswordSetupToken, User
from tests.db import ORIGIN, PASSWORD, login, make_user

NEW_PASSWORD = "Another-Horse-43"


@pytest.fixture
def org(unique_email):
    """A fresh organization per test, so admins left by other tests do not count."""
    return unique_email("org").split("@")[0]


@pytest.fixture
def admin(org, unique_email):
    return _principal(make_user(unique_email("admin"), "admin", org=org))


def _principal(user_id: str) -> Principal:
    with session_scope() as db:
        user, m, o = db.execute(
            select(User, OrganizationMembership, Organization)
            .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
            .join(Organization, Organization.id == OrganizationMembership.organization_id)
            .where(User.id == user_id)
        ).one()
        return Principal(user_id=user.id, email=user.email, full_name=user.full_name, session_id="-",
                         organization_id=o.id, tenant=o.slug, organization_name=o.name, role=m.role)  # fmt: skip


def _token(result: dict) -> str:
    return result["setup_url"].split("token=")[1]


def _call(fn, *args, **kw):
    with session_scope() as db:
        return fn(db, *args, **kw)


def _try_login(client, email, password=PASSWORD) -> int:
    body = {"email": email, "password": password}
    return client.post("/api/auth/login", json=body, headers=ORIGIN).status_code


def _audit_actions() -> list[str]:
    with session_scope() as db:
        return list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))


def test_invite_set_password_sign_in(client, admin, unique_email):
    email = unique_email("new")
    created = _call(service.create_user, admin, email.upper(), "New Person", "analyst")
    assert created["user"]["email"] == email
    assert created["user"]["status"] == "invited"
    assert _try_login(client, email) == 401  # no password yet

    token = _token(created)
    assert _call(service.inspect_setup_link, token, None)["purpose"] == "invite"
    _call(service.set_password, token, NEW_PASSWORD, None)
    login(client, email, NEW_PASSWORD)
    user = _call(service.get_user, admin, created["user"]["id"])
    assert user["status"] == "active" and user["last_sign_in_at"] is not None
    with pytest.raises(service.InvalidSetupLink):  # single use
        _call(service.set_password, token, NEW_PASSWORD, None)

    actions = _audit_actions()
    assert actions.count("user.created") == actions.count("user.setup_link.issued") == 1
    assert "auth.password.set" in actions and "auth.setup_link.invalid" in actions
    with session_scope() as db:
        assert all(token not in str((a.target, a.details)) for a in db.scalars(select(AuditLog)))
        assert db.scalar(select(PasswordSetupToken.token_hash).where(
            PasswordSetupToken.user_id == created["user"]["id"])) != token  # fmt: skip


def test_duplicate_email_is_a_conflict_and_changes_nothing(admin, unique_email):
    email = unique_email("dup")
    make_user(email, "viewer", org="acme")
    with pytest.raises(service.UserConflict):
        _call(service.create_user, admin, email, None, "viewer")
    assert _audit_actions() == []


def test_weak_password_leaves_the_link_usable(admin, unique_email):
    token = _token(_call(service.create_user, admin, unique_email("weak"), None, "viewer"))
    with pytest.raises(WeakPassword):
        _call(service.set_password, token, "short", None)
    _call(service.set_password, token, NEW_PASSWORD, None)


def test_expired_and_replaced_links_stop_working(admin, unique_email):
    created = _call(service.create_user, admin, unique_email("links"), None, "viewer")
    uid = created["user"]["id"]
    second = _call(service.issue_setup_link, admin, uid)
    with pytest.raises(service.InvalidSetupLink):
        _call(service.inspect_setup_link, _token(created), None)
    with session_scope() as db:
        db.execute(update(PasswordSetupToken).where(PasswordSetupToken.user_id == uid).values(
            expires_at=datetime.now(UTC) - timedelta(seconds=1)))  # fmt: skip
    with pytest.raises(service.InvalidSetupLink):
        _call(service.set_password, _token(second), NEW_PASSWORD, None)


def test_reset_link_ends_existing_sessions(client, admin, org, unique_email):
    email = unique_email("reset")
    uid = make_user(email, "analyst", org=org)
    login(client, email)
    link = _call(service.issue_setup_link, admin, uid)
    assert link["purpose"] == "reset"
    assert client.get("/api/auth/me").status_code == 200  # issuing alone changes nothing
    _call(service.set_password, _token(link), NEW_PASSWORD, None)
    assert client.get("/api/auth/me").status_code == 401


def test_deactivation_blocks_sign_in_sessions_and_links(client, admin, org, unique_email):
    email = unique_email("off")
    uid = make_user(email, "analyst", org=org)
    login(client, email)
    link = _call(service.issue_setup_link, admin, uid)
    for _ in range(2):  # idempotent
        assert _call(service.deactivate_user, admin, uid)["status"] == "deactivated"
    assert _audit_actions().count("user.deactivated") == 1
    assert client.get("/api/auth/me").status_code == 401
    assert _try_login(client, email) == 401
    with pytest.raises(service.InvalidSetupLink):
        _call(service.set_password, _token(link), NEW_PASSWORD, None)
    with pytest.raises(service.UserConflict):
        _call(service.issue_setup_link, admin, uid)
    assert _call(service.activate_user, admin, uid)["status"] == "active"
    assert _try_login(client, email) == 200


def test_inactive_membership_is_ignored_even_with_a_live_session(client, org, unique_email):
    """The filter itself, without the session revocation that deactivate_user also does."""
    email = unique_email("two-orgs")
    uid = make_user(email, "analyst", org=org)
    with session_scope() as db:
        acme = db.scalar(select(Organization).where(Organization.slug == "acme"))
        if acme is None:
            acme = Organization(slug="acme", name="Acme")
            db.add(acme)
            db.flush()
        db.add(OrganizationMembership(organization_id=acme.id, user_id=uid, role="viewer"))
    login(client, email)
    with session_scope() as db:
        db.execute(update(OrganizationMembership).where(
            OrganizationMembership.user_id == uid, OrganizationMembership.role == "analyst"
        ).values(is_active=False))  # fmt: skip
    me = client.get("/api/auth/me").json()
    assert me["organization"]["slug"] == "acme"
    assert [m["slug"] for m in me["memberships"]] == ["acme"]
    assert client.get("/api/auth/me", headers={"X-Organization": org}).status_code == 403


def test_admin_cannot_take_over_a_user_of_a_second_organization(admin, org, unique_email):
    uid = make_user(unique_email("shared"), "analyst", org=org)
    with session_scope() as db:
        other = Organization(slug=f"{org}-b", name="B")
        db.add(other)
        db.flush()
        db.add(OrganizationMembership(organization_id=other.id, user_id=uid, role="admin"))
    with pytest.raises(service.UserConflict):
        _call(service.issue_setup_link, admin, uid)


def test_other_organizations_users_are_not_found(admin, unique_email):
    uid = make_user(unique_email("foreign"), "viewer", org="acme")
    for target in (uid, "not-a-uuid"):
        for call in (
            lambda t=target: _call(service.get_user, admin, t),
            lambda t=target: _call(service.update_user, admin, t, {"role": "analyst"}),
            lambda t=target: _call(service.deactivate_user, admin, t),
            lambda t=target: _call(service.activate_user, admin, t),
            lambda t=target: _call(service.revoke_user_sessions, admin, t),
            lambda t=target: _call(service.issue_setup_link, admin, t),
        ):
            with pytest.raises(service.UserNotFound):
                call()
    assert uid not in [u["id"] for u in _call(service.list_users, admin)["items"]]


def test_list_filters_and_search(admin, org, unique_email):
    viewer = make_user(unique_email("v_x"), "viewer", org=org)
    _call(service.create_user, admin, unique_email("inv"), "100% Real", "viewer")
    _call(service.deactivate_user, admin, viewer)

    def ids(**kw):
        return [u["id"] for u in _call(service.list_users, admin, **kw)["items"]]

    assert ids(status="deactivated") == [viewer] == ids(q="V_X")
    assert ids(status="active") == ids(role="admin") == [admin.user_id]
    assert len(ids(status="invited")) == len(ids(q="0%")) == 1
    page = _call(service.list_users, admin, limit=1, offset=1)
    assert page["total"] == 3 and len(page["items"]) == 1


def test_admin_cannot_change_or_deactivate_themselves(admin, org, unique_email):
    make_user(unique_email("second"), "admin", org=org)  # so the last-admin rule is not the reason
    for uid in (admin.user_id, admin.user_id.upper()):
        with pytest.raises(service.UserConflict):
            _call(service.update_user, admin, uid, {"role": "viewer"})
        with pytest.raises(service.UserConflict):
            _call(service.deactivate_user, admin, uid)


def test_invited_admin_does_not_count_as_an_active_admin(admin, unique_email):
    _call(service.create_user, admin, unique_email("inv-admin"), None, "admin")
    assert _call(service.lock_active_admins, admin.organization_id) == {admin.user_id}


@pytest.mark.parametrize("action", ["demote", "deactivate"])
def test_two_admins_removing_each_other_leaves_one(admin, org, unique_email, action):
    other = _principal(make_user(unique_email("rival"), "admin", org=org))
    start, results = threading.Barrier(2), []

    def remove(actor, target):
        start.wait()
        try:
            if action == "demote":
                _call(service.update_user, actor, target.user_id, {"role": "analyst"})
            else:
                _call(service.deactivate_user, actor, target.user_id)
            results.append("ok")
        except service.UserConflict:
            results.append("conflict")

    threads = [threading.Thread(target=remove, args=pair) for pair in ((admin, other), (other, admin))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert sorted(results) == ["conflict", "ok"]
    assert len(_call(service.lock_active_admins, admin.organization_id)) == 1


def test_bootstrap_cli_is_available_again_only_without_an_active_admin(admin, org, unique_email):
    from scripts.users import create_admin

    with pytest.raises(SystemExit, match="already has an active admin"):
        create_admin(unique_email("boot"), None, org, org, PASSWORD)
    with session_scope() as db:
        db.execute(update(OrganizationMembership).where(
            OrganizationMembership.user_id == admin.user_id).values(is_active=False))  # fmt: skip
    assert create_admin(unique_email("boot"), None, org, org, PASSWORD)
