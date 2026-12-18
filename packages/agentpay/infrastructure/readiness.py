"""Readiness checks for the dependencies a process needs before it can serve traffic.

PostgreSQL is checked by logging in as the application role (M1-12, M0 QA D8): an open port
says nothing about whether the API's own credentials work. On that same connection the check
reads the stored schema revision (ADR-071, DATA_MODEL §4.1), so a database that was never
migrated, or is behind this code, is not ready. Redis and Redpanda are still checked for TCP
reachability only; no feature uses a client for them yet.
"""

from __future__ import annotations

import asyncio
import logging
import math
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

import psycopg

from agentpay.infrastructure.db.schema_revision import (
    KNOWN_SCHEMA_REVISIONS,
    SchemaRevisionStatus,
    schema_revision_status,
)
from agentpay.infrastructure.settings import Settings

logger = logging.getLogger(__name__)

CheckFunction = Callable[[], Awaitable[None]]
"""Completes when the dependency is reachable; raises otherwise."""


@dataclass(frozen=True, slots=True)
class ReadinessCheck:
    name: str
    check: CheckFunction


@dataclass(frozen=True, slots=True)
class ReadinessReport:
    reachable: tuple[str, ...]
    unreachable: tuple[str, ...]

    @property
    def ready(self) -> bool:
        # Fail closed: a report that checked nothing does not prove any dependency is up.
        return bool(self.reachable) and not self.unreachable


async def tcp_connect(host: str, port: int) -> None:
    _, writer = await asyncio.open_connection(host, port)
    writer.close()
    await writer.wait_closed()


async def tcp_connect_any(addresses: Sequence[tuple[str, int]]) -> None:
    """Succeed if any address accepts a connection, as a Kafka client needs only one broker."""
    last_error: OSError | None = None
    for host, port in addresses:
        try:
            await tcp_connect(host, port)
        except OSError as exc:
            last_error = exc
        else:
            return
    raise last_error if last_error is not None else OSError("no addresses configured")


class SchemaRevisionBehindError(Exception):
    """The database is at an earlier known revision: a migration this code needs has not run."""


class SchemaRevisionInvalidError(Exception):
    """The version table holds zero rows, several rows, or something that is not a revision."""


_SCHEMA_REVISION_QUERY = "SELECT version_num FROM public.alembic_version"


def require_ready_schema_revision(
    rows: list[tuple[object, ...]], known: tuple[str, ...] = KNOWN_SCHEMA_REVISIONS
) -> None:
    """Return if the stored revision lets this code serve; raise if it does not (ADR-071).

    A revision this code does not know means the database is ahead of it, as in a
    migrate-then-deploy rollout. Reporting 503 there would take every running instance out of
    rotation before a new one is up, so it is ready, and the warning is the signal.
    """
    status = schema_revision_status(rows, known)
    if status == SchemaRevisionStatus.CURRENT:
        return
    if status == SchemaRevisionStatus.UNKNOWN:
        logger.warning(
            "readiness.schema_revision_unrecognised",
            extra={"dependency": "postgres", "schema_revision": rows[0][0]},
        )
        return
    if status == SchemaRevisionStatus.BEHIND:
        raise SchemaRevisionBehindError
    raise SchemaRevisionInvalidError


def readiness_statement_timeout_ms(timeout_seconds: float) -> int:
    # statement_timeout = 0 disables the limit, so never round down to it.
    return max(1, math.ceil(timeout_seconds * 1000))


# libpq reads connect_timeout in whole seconds and treats anything below 2 as 2.
_MIN_LIBPQ_CONNECT_TIMEOUT = 2


def _log_in_as_application_role(settings: Settings) -> None:
    # A fresh connection on every probe, never a pooled one: a pooled session would keep
    # reporting ready after the application role's password was changed or the role removed.
    # Raises MissingDatabaseCredentialError when no application password is configured.
    arguments = settings.app_database_url().translate_connect_args(
        username="user", database="dbname"
    )
    timeout = max(_MIN_LIBPQ_CONNECT_TIMEOUT, math.ceil(settings.readiness_timeout_seconds))
    statement_timeout = readiness_statement_timeout_ms(settings.readiness_timeout_seconds)
    with psycopg.connect(
        **arguments,
        connect_timeout=timeout,
        # Set at login, so the revision read below is the only statement the probe sends.
        options=f"-c statement_timeout={statement_timeout}",
        application_name="agentpay-readiness",
        autocommit=True,
    ) as connection:
        # A missing table or a missing grant raises here (UndefinedTable, InsufficientPrivilege).
        rows = connection.execute(_SCHEMA_REVISION_QUERY).fetchall()
    require_ready_schema_revision(rows)


def postgres_login_check(settings: Settings) -> ReadinessCheck:
    """``postgres`` is ready only if the application role can log in to the configured database
    and the stored schema revision is this code's head or one it does not know (ADR-071).

    psycopg is synchronous here (ADR-066), so the probe runs in a worker thread. libpq's own
    connect timeout and the session's ``statement_timeout`` bound that thread after
    ``check_readiness`` has stopped waiting for it.
    """

    async def postgres() -> None:
        await asyncio.to_thread(_log_in_as_application_role, settings)

    return ReadinessCheck("postgres", postgres)


def dependency_readiness_checks(settings: Settings) -> list[ReadinessCheck]:
    """The checks ``/readyz`` runs by default: PostgreSQL login, Redis and Redpanda TCP."""

    async def redis() -> None:
        await tcp_connect(settings.redis_host, settings.redis_port)

    async def redpanda() -> None:
        await tcp_connect_any(settings.redpanda_brokers)

    return [
        postgres_login_check(settings),
        ReadinessCheck("redis", redis),
        ReadinessCheck("redpanda", redpanda),
    ]


async def _is_reachable(check: ReadinessCheck, timeout_seconds: float) -> bool:
    try:
        await asyncio.wait_for(check.check(), timeout=timeout_seconds)
    except Exception as exc:
        # Any failure, including a bug in the check itself, means not ready (fail closed).
        # The exception message is not logged: driver errors can embed addresses or credentials.
        logger.warning(
            "readiness.dependency_unreachable",
            extra={"dependency": check.name, "error_type": type(exc).__name__},
        )
        return False
    return True


async def check_readiness(
    checks: Sequence[ReadinessCheck], timeout_seconds: float
) -> ReadinessReport:
    results = await asyncio.gather(*(_is_reachable(c, timeout_seconds) for c in checks))
    return ReadinessReport(
        reachable=tuple(c.name for c, ok in zip(checks, results, strict=True) if ok),
        unreachable=tuple(c.name for c, ok in zip(checks, results, strict=True) if not ok),
    )
