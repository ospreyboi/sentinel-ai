"""Engine/session factory and schema bootstrap."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from core.config import get_settings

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


class SchemaOutOfDate(RuntimeError):
    pass


def assert_schema_current() -> None:
    """Fail fast at startup if migrations were not applied (they are a separate deploy step:
    `python -m scripts.migrate`). The app never changes the schema by itself."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    head = ScriptDirectory.from_config(Config("alembic.ini")).get_current_head()
    try:
        with engine.connect() as conn:
            current = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
    except Exception as exc:  # table missing = never migrated
        raise SchemaOutOfDate("database not migrated: run `python -m scripts.migrate`") from exc
    if current != head:
        raise SchemaOutOfDate(f"database at {current}, code expects {head}: run `python -m scripts.migrate`")
