"""Test configuration shared by every suite.

  tests/unit         pure functions, no database
  tests/integration  API behaviour through FastAPI's TestClient, real Postgres
  tests/security     the attacks Milestone 1 must stop (escalation, CSRF, brute force, ...)
  tests/migrations   upgrade / check / downgrade / adoption of older databases
  tests/e2e          the whole stack as subprocesses (RUN_INTEGRATION=1)

Database tests NEVER touch the development database. They use TEST_DATABASE_URL (default:
the `sentinel_test` database on the same server), which is dropped and re-created each run.
The environment is set here, before any app module is imported, because settings and the
SQLAlchemy engine are created at import time.
"""

import os

TEST_DB_URL = os.environ.get(
    "TEST_DATABASE_URL", "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel_test"
)
if not TEST_DB_URL.rsplit("/", 1)[-1].split("?")[0].endswith("_test"):
    raise SystemExit(f"Refusing to run: test database name must end with _test ({TEST_DB_URL})")

os.environ.update(
    DATABASE_URL=TEST_DB_URL,
    EMBEDDING_BACKEND="hash",  # offline, no model download
    LLM_MODEL="",
    FRONTEND_ORIGIN="http://testserver",
    COOKIE_SECURE="false",
    DEMO_MODE="false",
    LOGIN_MAX_FAILURES="5",
)
