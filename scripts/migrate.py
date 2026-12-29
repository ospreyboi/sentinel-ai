"""Bring the database schema up to date. Run as a separate step, before the app starts:

    python -m scripts.migrate            (docker compose runs this as the `migrate` service)

Runs as the schema owner (MIGRATION_DATABASE_URL, falling back to DATABASE_URL), then:
  * creates the LangGraph checkpoint tables (the app account cannot create tables)
  * if APP_DB_PASSWORD is set, creates/updates the least-privilege app account

Handles three cases:
  * empty database             -> create everything from migration 0001 upward
  * database from v0.1-v0.3    -> built by create_all, no Alembic history: widen one column the
                                  old code altered at startup, mark it as "0001" (stamp), upgrade
  * database already on Alembic -> apply any newer migrations
"""

import logging
import re

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from core.config import get_settings

log = logging.getLogger("sentinel.migrate")


def owner_url() -> str:
    s = get_settings()
    return s.migration_database_url or s.database_url


def alembic_config() -> Config:
    cfg = Config("alembic.ini")
    cfg.attributes["database_url"] = owner_url()
    return cfg


def setup_checkpointer(url: str) -> None:
    from langgraph.checkpoint.postgres import PostgresSaver

    with PostgresSaver.from_conn_string(url.replace("postgresql+psycopg://", "postgresql://")) as saver:
        saver.setup()


def ensure_app_role(engine, user: str, password: str) -> None:
    """Least privilege for the running app: read/write rows, nothing else.
    No CREATE/ALTER/DROP, no TRUNCATE, and audit_logs is insert + select only."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{2,40}", user):
        raise SystemExit(f"invalid APP_DB_USER {user!r}")
    with engine.begin() as c:
        db = c.execute(text("SELECT current_database()")).scalar()
        exists = c.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :u"), {"u": user}).scalar()
        verb = "ALTER" if exists else "CREATE"
        pw = password.replace("'", "''")  # DDL can't take bind parameters
        c.execute(text(f"{verb} ROLE {user} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                       f"NOBYPASSRLS PASSWORD '{pw}'"))  # fmt: skip  # noqa: S608
        for stmt in (
            f'GRANT CONNECT ON DATABASE "{db}" TO {user}',
            f"REVOKE CREATE ON SCHEMA public FROM {user}",
            f"GRANT USAGE ON SCHEMA public TO {user}",
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {user}",
            f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {user}",
            f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM {user}",
            f"REVOKE INSERT, UPDATE, DELETE ON alembic_version FROM {user}",
        ):
            c.execute(text(stmt))
    log.info("app database account '%s' is ready (data-only privileges)", user)


def migrate() -> None:
    cfg = alembic_config()
    engine = create_engine(owner_url())
    tables = set(inspect(engine).get_table_names())
    if "alembic_version" not in tables and "security_events" in tables:
        log.warning("pre-Alembic database detected: adopting it as revision 0001")
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE security_events ALTER COLUMN status TYPE varchar(120)"))
        command.stamp(cfg, "0001")
    command.upgrade(cfg, "head")
    setup_checkpointer(owner_url())
    s = get_settings()
    if s.app_db_password:
        ensure_app_role(engine, s.app_db_user, s.app_db_password)
    engine.dispose()
    log.info("database schema is up to date")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    migrate()
