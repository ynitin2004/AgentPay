"""Readiness checks for the dependencies a process needs before it can serve traffic.

M0 checks plain TCP reachability. It proves the dependency is listening without adding a
database, Redis, or Kafka client before any feature uses one.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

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


def tcp_readiness_checks(settings: Settings) -> list[ReadinessCheck]:
    async def postgres() -> None:
        await tcp_connect(settings.postgres_host, settings.postgres_port)

    async def redis() -> None:
        await tcp_connect(settings.redis_host, settings.redis_port)

    async def redpanda() -> None:
        await tcp_connect_any(settings.redpanda_brokers)

    return [
        ReadinessCheck("postgres", postgres),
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
