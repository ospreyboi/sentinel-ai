"""Engine/session factory and schema bootstrap."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from core.config import get_settings
from core.models import Base

engine = create_engine(get_settings().database_url, pool_pre_ping=True, pool_size=5, max_overflow=5)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope: commit on success, rollback on error."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


_AUDIT_TRIGGER_FN = """
CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only';
END;
$$ LANGUAGE plpgsql
"""


def init_db() -> None:
    """Create extension, tables, and the append-only trigger. Safe to run repeatedly."""
    with engine.begin() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        # v0.3 migration: widen security_events.status for web-sensor rule lists (no-op if done).
        conn.execute(text("ALTER TABLE security_events ALTER COLUMN status TYPE varchar(120)"))
        conn.execute(text(_AUDIT_TRIGGER_FN))
        conn.execute(text("DROP TRIGGER IF EXISTS audit_logs_no_change ON audit_logs"))
        conn.execute(
            text(
                "CREATE TRIGGER audit_logs_no_change BEFORE UPDATE OR DELETE ON audit_logs "
                "FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only()"
            )
        )
