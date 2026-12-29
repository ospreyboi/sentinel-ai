"""Helpers for tests that need Postgres: create the throwaway database, build users, log in."""

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

PASSWORD = "Correct-Horse-42"
ORIGIN = {"Origin": "http://testserver"}


def server_reachable(url: str) -> bool:
    try:
        eng = create_engine(make_url(url).set(database="postgres"))
        with eng.connect():
            pass
        eng.dispose()
        return True
    except Exception:  # noqa: BLE001
        return False


def recreate_database(url: str) -> None:
    """DROP + CREATE the database named in `url` (must end with _test) and enable pgvector."""
    u = make_url(url)
    assert u.database.endswith("_test"), u.database
    admin = create_engine(u.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{u.database}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{u.database}"'))
    admin.dispose()


class StubRunner:
    """Stands in for the LangGraph runner: API tests check auth, not the agent."""

    def __init__(self):
        self.start = AsyncMock()
        self.resume = AsyncMock()
        self.recover = AsyncMock()

    async def snapshot(self, inv_id):
        return {"values": {"status": "completed"}, "pending_approval": None}


@asynccontextmanager
async def stub_lifespan(app):
    app.state.runner = StubRunner()
    yield


def make_user(email: str, role: str, org: str = "acme", password: str = PASSWORD, active: bool = True) -> str:
    from sqlalchemy import select

    from backend.auth.password import hash_password
    from core.database import session_scope
    from core.models import Organization, OrganizationMembership, User

    with session_scope() as s:
        o = s.scalar(select(Organization).where(Organization.slug == org))
        if o is None:
            o = Organization(slug=org, name=org.title())
            s.add(o)
            s.flush()
        u = User(email=email.lower(), full_name=email.split("@")[0], password_hash=hash_password(password),
                 is_active=active)  # fmt: skip
        s.add(u)
        s.flush()
        s.add(OrganizationMembership(organization_id=o.id, user_id=u.id, role=role))
        return u.id


def login(client, email: str, password: str = PASSWORD) -> str:
    """Log in; returns the CSRF token to send as X-CSRF-Token on unsafe requests."""
    r = client.post("/api/auth/login", json={"email": email, "password": password}, headers=ORIGIN)
    assert r.status_code == 200, r.text
    return client.cookies.get("sentinel_csrf")


def unsafe_headers(csrf: str) -> dict:
    return ORIGIN | {"X-CSRF-Token": csrf}
