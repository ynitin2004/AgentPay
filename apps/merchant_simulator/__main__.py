"""``uv run python -m apps.merchant_simulator {migrate|serve}`` from the repository root.

``migrate`` applies ``schema.sql`` as the simulator role (needs only the ``SIMULATOR_POSTGRES_*``
settings). ``serve`` refuses to start when the tokens are unusable (exit 2) or the database is
unreachable or at another schema version (exit 3); messages name settings, never their values.
"""

from __future__ import annotations

import argparse
import sys

import psycopg
import uvicorn

from apps.merchant_simulator.app import create_app
from apps.merchant_simulator.schema import (
    SCHEMA_VERSION,
    Database,
    SchemaVersionError,
    apply_schema,
    verify_schema_version,
)
from apps.merchant_simulator.settings import (
    SimulatorConfigurationError,
    load_database_settings,
    load_settings,
)
from apps.merchant_simulator.store import Store
from apps.merchant_simulator.tracing import configure_tracing

EXIT_CONFIGURATION = 2
EXIT_DATABASE = 3


def _refuse(message: str, code: int) -> int:
    print(f"merchant simulator: refusing to start: {message}", file=sys.stderr)
    return code


def _migrate() -> int:
    try:
        settings = load_database_settings()
    except SimulatorConfigurationError as exc:
        return _refuse(str(exc), EXIT_CONFIGURATION)
    try:
        apply_schema(Database(settings))
    except SchemaVersionError as exc:
        return _refuse(str(exc), EXIT_DATABASE)
    except psycopg.Error as exc:
        return _refuse(f"database error during migrate ({type(exc).__name__})", EXIT_DATABASE)
    print(f"merchant simulator: schema version {SCHEMA_VERSION} applied")
    return 0


def _serve() -> int:
    try:
        settings = load_settings()
    except SimulatorConfigurationError as exc:
        return _refuse(str(exc), EXIT_CONFIGURATION)
    database = Database(settings)
    try:
        verify_schema_version(database)
    except SchemaVersionError as exc:
        return _refuse(str(exc), EXIT_DATABASE)
    except psycopg.Error as exc:
        return _refuse(f"database unreachable ({type(exc).__name__})", EXIT_DATABASE)
    try:
        provider = configure_tracing()
    except ValueError as exc:
        return _refuse(str(exc), EXIT_CONFIGURATION)
    try:
        uvicorn.run(
            create_app(settings, Store(database)),
            host=settings.host,
            port=settings.port,
            access_log=False,
            log_level="info",
        )
    finally:
        if provider is not None:
            provider.shutdown()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m apps.merchant_simulator")
    parser.add_argument("command", choices=["migrate", "serve"])
    arguments = parser.parse_args(argv)
    if arguments.command == "migrate":
        return _migrate()
    return _serve()


if __name__ == "__main__":
    sys.exit(main())
