"""Connections to the simulator's database, and its versioned schema (ADR-131).

No Alembic: the simulator is a test double with its own release cycle. ``schema.sql`` holds
version ``SCHEMA_VERSION``; ``migrate`` applies it in one transaction and ``serve`` refuses to
start unless the stored version equals the code's.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import psycopg

from apps.merchant_simulator.settings import DatabaseSettings

SCHEMA_VERSION = 1
SCHEMA_FILE = Path(__file__).with_name("schema.sql")

# Serialises concurrent `migrate` runs; CREATE ... IF NOT EXISTS alone can race on catalog rows.
_MIGRATE_LOCK_KEY = 0x5349_4D5F_4D49_4752  # "SIM_MIGR"

# Bounds on how long one call may wait or run; the worker's client timeout is the real limit.
_SESSION_OPTIONS = "-c statement_timeout=10000 -c lock_timeout=10000"


class SchemaVersionError(Exception):
    """The database is not at the schema version this code was written for."""


class Database:
    """Opens connections as the simulator role. Credentials are passed as keywords, never in
    a URL, so a password with URL or shell metacharacters needs no quoting."""

    def __init__(self, settings: DatabaseSettings) -> None:
        self._settings = settings

    def connect(self) -> psycopg.Connection[tuple[Any, ...]]:
        settings = self._settings
        return psycopg.connect(
            host=settings.postgres_host,
            port=settings.postgres_port,
            dbname=settings.postgres_db,
            user=settings.postgres_user,
            password=settings.postgres_password.get_secret_value(),
            connect_timeout=10,
            options=_SESSION_OPTIONS,
            application_name="merchant-simulator",
        )


def _stored_version(connection: psycopg.Connection[tuple[Any, ...]]) -> int | None:
    exists = connection.execute("SELECT to_regclass('simulator.schema_version')").fetchone()
    if exists is None or exists[0] is None:
        return None
    row = connection.execute("SELECT version FROM simulator.schema_version").fetchone()
    return None if row is None else int(row[0])


def apply_schema(database: Database) -> None:
    """Apply ``schema.sql`` and record ``SCHEMA_VERSION``, all in one transaction."""
    with database.connect() as connection:
        connection.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATE_LOCK_KEY,))
        stored = _stored_version(connection)
        if stored is not None and stored != SCHEMA_VERSION:
            raise SchemaVersionError(
                f"the database is at simulator schema version {stored}; this code applies"
                f" version {SCHEMA_VERSION} and will not change another version"
            )
        connection.execute(SCHEMA_FILE.read_text(encoding="utf-8").encode("utf-8"))
        connection.execute(
            "INSERT INTO simulator.schema_version (singleton, version, applied_at)"
            " VALUES (true, %s, now()) ON CONFLICT (singleton) DO NOTHING",
            (SCHEMA_VERSION,),
        )


def verify_schema_version(database: Database) -> None:
    with database.connect() as connection:
        stored = _stored_version(connection)
    if stored != SCHEMA_VERSION:
        found = "no schema" if stored is None else f"version {stored}"
        raise SchemaVersionError(
            f"the simulator database has {found}; this code needs version {SCHEMA_VERSION}"
            " (run `python -m apps.merchant_simulator migrate`)"
        )
