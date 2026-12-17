"""Alembic environment for AgentPay.

Online mode connects as the migration role using ``AGENTPAY_POSTGRES_*`` settings; the URL is
never stored in ``alembic.ini``. Offline mode (``--sql``) needs no database and no credential:
it only needs the dialect to render SQL.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import URL, create_engine, pool, text

from agentpay.infrastructure.db.tables import SCHEMA, metadata
from agentpay.infrastructure.settings import DATABASE_DRIVER, Settings

config = context.config

if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# For `alembic check` and autogenerate. Revisions are still reviewed by hand: autogenerate does
# not see CHECK constraints, triggers, functions, or privileges.
target_metadata = metadata

# alembic_version lives in `public`, not in the `agentpay` schema, because the baseline
# revision creates that schema and the downgrade to base drops it.
VERSION_TABLE_SCHEMA = "public"


def include_name(name: str | None, type_: str, parent_names: object) -> bool:
    # Compare only the application schema; `public` holds nothing but alembic_version.
    if type_ == "schema":
        return name == SCHEMA
    return True


# A migration waiting on a lock held by live traffic queues every later query behind it.
# Fail fast instead and retry the migration.
SET_LOCK_TIMEOUT = text("SET lock_timeout = '5s'")


def run_migrations_offline() -> None:
    context.configure(
        url=URL.create(DATABASE_DRIVER),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        version_table_schema=VERSION_TABLE_SCHEMA,
        transaction_per_migration=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(Settings().migration_database_url(), poolclass=pool.NullPool)
    try:
        with engine.connect() as connection:
            connection.execute(SET_LOCK_TIMEOUT)
            connection.commit()
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                version_table_schema=VERSION_TABLE_SCHEMA,
                transaction_per_migration=True,
                include_schemas=True,
                include_name=include_name,
                compare_server_default=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
