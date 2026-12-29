"""Alembic environment: uses the app's DATABASE_URL and model metadata (no second config)."""

from alembic import context
from sqlalchemy import engine_from_config, pool

from core.config import get_settings
from core.models import Base

config = context.config

# Tables owned by other tools: autogenerate must never propose dropping them.
# LangGraph's checkpoint tables are created by scripts.migrate (PostgresSaver.setup()).
EXTERNAL_TABLES = {"checkpoints", "checkpoint_blobs", "checkpoint_writes", "checkpoint_migrations"}


def include_object(obj, name, type_, reflected, compare_to):
    if type_ == "table" and name in EXTERNAL_TABLES:
        return False
    if type_ == "index" and getattr(obj, "table", None) is not None and obj.table.name in EXTERNAL_TABLES:
        return False
    return True


# Tests can point a migration run at a throwaway database: Config.attributes["database_url"].
config.set_main_option("sqlalchemy.url", config.attributes.get("database_url") or get_settings().database_url)
target_metadata = Base.metadata


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}), prefix="sqlalchemy.", poolclass=pool.NullPool
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            include_object=include_object,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("Offline mode is not supported; run against a database.")
run_migrations_online()
