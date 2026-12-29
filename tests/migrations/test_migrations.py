"""Schema history works in both directions and old databases are adopted safely.

Uses its own throwaway database (<test db>_mig_test), never the app's test database.
"""

import os

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from tests.db import recreate_database, server_reachable


@pytest.fixture
def mig_url():
    base = os.environ["DATABASE_URL"]
    if not server_reachable(base):
        pytest.skip("Postgres not reachable")
    u = make_url(base)
    url = u.set(database=u.database.removesuffix("_test") + "_mig_test").render_as_string(hide_password=False)
    recreate_database(url)
    return url


def _cfg(url: str) -> Config:
    cfg = Config("alembic.ini")
    cfg.attributes["database_url"] = url
    return cfg


def test_upgrade_check_downgrade_upgrade(mig_url):
    cfg = _cfg(mig_url)
    command.upgrade(cfg, "head")
    command.check(cfg)  # models and migrations agree: no pending autogenerate ops
    command.downgrade(cfg, "0001")
    eng = create_engine(mig_url)
    assert "organization_memberships" not in inspect(eng).get_table_names()
    assert "users" in inspect(eng).get_table_names()  # the pre-M1 users table is back
    eng.dispose()
    command.upgrade(cfg, "head")


def test_existing_data_is_backfilled_into_an_organization(mig_url):
    cfg = _cfg(mig_url)
    command.upgrade(cfg, "0001")
    eng = create_engine(mig_url)
    with eng.begin() as c:
        c.execute(text("INSERT INTO users (id, tenant_id, name, email, department, role) VALUES "
                       "('U1', 'acme', 'Ann', 'ann@acme.example', 'Sales', 'employee'), "
                       "('A1', 'acme', 'Old analyst', 'a1@acme.example', 'SOC', 'soc_l1')"))  # fmt: skip
        c.execute(text("INSERT INTO incidents (id, tenant_id, source_alert_id, title, severity, status, "
                       "created_by) VALUES ('I1', 'globex', 'AL1', 't', 'low', 'draft', 'x')"))  # fmt: skip
    command.upgrade(cfg, "head")
    with eng.connect() as c:
        orgs = {r[0] for r in c.execute(text("SELECT slug FROM organizations"))}
        employees = [r[0] for r in c.execute(text("SELECT id FROM employees"))]
        logins = c.execute(text("SELECT count(*) FROM users")).scalar()
    eng.dispose()
    assert {"acme", "globex"} <= orgs  # every tenant that had data got an organization
    assert employees == ["U1"]  # monitored people kept; old API-key analysts removed
    assert logins == 0  # no login accounts invented: the first admin comes from the CLI


def test_user_management_migration_keeps_members_and_downgrades_safely(mig_url):
    cfg = _cfg(mig_url)
    command.upgrade(cfg, "0002")
    eng = create_engine(mig_url)
    with eng.begin() as c:
        c.execute(text("INSERT INTO organizations (slug, name) VALUES ('acme', 'Acme')"))
        c.execute(
            text("INSERT INTO users (email, password_hash) VALUES ('kept@x.io', 'h'), ('off@x.io', 'h')")
        )
        c.execute(text("INSERT INTO organization_memberships (organization_id, user_id, role) "
                       "SELECT o.id, u.id, 'analyst' FROM organizations o, users u"))  # fmt: skip
    command.upgrade(cfg, "head")
    with eng.begin() as c:
        # everybody who was a member before the migration is still active
        assert c.execute(text("SELECT count(*) FROM organization_memberships WHERE is_active")).scalar() == 2
        c.execute(text("UPDATE organization_memberships SET is_active = false WHERE user_id = "
                       "(SELECT id FROM users WHERE email = 'off@x.io')"))  # fmt: skip
        c.execute(text("INSERT INTO users (email) VALUES ('invited@x.io')"))
        c.execute(text("INSERT INTO password_setup_tokens (user_id, token_hash, purpose, expires_at) "
                       "SELECT id, 'x', 'invite', now() FROM users WHERE email = 'invited@x.io'"))  # fmt: skip
    command.downgrade(cfg, "0002")
    with eng.connect() as c:
        users = {r[0] for r in c.execute(text("SELECT email FROM users"))}
        members = {r[0] for r in c.execute(text(
            "SELECT email FROM users JOIN organization_memberships m ON m.user_id = users.id"))}  # fmt: skip
    eng.dispose()
    assert users == {"kept@x.io", "off@x.io"}  # invited users cannot exist without a password in 0002
    assert members == {"kept@x.io"}  # a deactivated person must not get access back
    command.upgrade(cfg, "head")


def test_app_account_has_data_only_privileges(mig_url):
    from sqlalchemy.exc import DBAPIError

    from scripts.migrate import ensure_app_role, setup_checkpointer

    command.upgrade(_cfg(mig_url), "head")
    setup_checkpointer(mig_url)
    owner = create_engine(mig_url)
    ensure_app_role(owner, "sentinel_app_test", "app-test-pw")
    ensure_app_role(owner, "sentinel_app_test", "app-test-pw")  # idempotent
    owner.dispose()

    app = create_engine(make_url(mig_url).set(username="sentinel_app_test", password="app-test-pw"))
    with app.begin() as c:
        c.execute(
            text("INSERT INTO organizations (id, slug, name) VALUES (gen_random_uuid(), 'acme', 'Acme')")
        )
        c.execute(text("INSERT INTO audit_logs (tenant_id, actor, action, success, details) "
                       "VALUES ('acme', 'test', 'x', true, '{}')"))  # fmt: skip
        assert c.execute(text("SELECT count(*) FROM checkpoints")).scalar() == 0
        assert c.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")).scalar() is False
    for forbidden in (
        "CREATE TABLE evil (id int)",
        "DROP TABLE organizations",
        "ALTER TABLE users ADD COLUMN x int",
        "TRUNCATE audit_logs",
        "DELETE FROM audit_logs",
        "UPDATE audit_logs SET success = false",
        "UPDATE alembic_version SET version_num = '0001'",
    ):
        with pytest.raises(DBAPIError), app.begin() as c:
            c.execute(text(forbidden))
    app.dispose()
