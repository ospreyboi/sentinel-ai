"""Fixtures for database suites. Imported by their conftest.py files."""

import itertools
import os

import pytest
from sqlalchemy import text

from tests.db import recreate_database, server_reachable, stub_lifespan

_counter = itertools.count()


@pytest.fixture(scope="session")
def database():
    url = os.environ["DATABASE_URL"]
    if not server_reachable(url):
        pytest.skip("Postgres not reachable (set TEST_DATABASE_URL)")
    recreate_database(url)
    from scripts.migrate import migrate

    migrate()
    return url


@pytest.fixture(autouse=True)
def clean_state(database):
    """Each test starts with no sessions, audit rows or investigations (users stay; tests use unique ones).
    TRUNCATE is allowed on audit_logs; UPDATE/DELETE are blocked by the append-only trigger."""
    from core.database import engine

    with engine.begin() as c:
        c.execute(
            text("TRUNCATE user_sessions, audit_logs, analyst_approvals, incidents, investigations CASCADE")
        )
    yield


@pytest.fixture
def client(database):
    from fastapi.testclient import TestClient

    from backend.main import app

    app.router.lifespan_context = stub_lifespan
    with TestClient(app) as c:
        yield c


@pytest.fixture
def other_client(database):
    """A second browser (separate cookie jar)."""
    from fastapi.testclient import TestClient

    from backend.main import app

    app.router.lifespan_context = stub_lifespan
    with TestClient(app) as c:
        yield c


@pytest.fixture
def unique_email():
    return lambda prefix="user": f"{prefix}{next(_counter)}-{os.getpid()}@test.sentinel"
