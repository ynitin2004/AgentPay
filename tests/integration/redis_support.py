"""A real Redis for the rate-limit tests (task M6-06; ADR-145; FAILURE_MATRIX F-02, F-109).

Same image pin as ``compose.yaml`` (Redis 7: ``EXPIRE ... NX`` needs it). ``redis_server`` is
one container per module; ``disposable_redis`` is one per test, for tests that stop or pause
it. Docker is checked the way ``conftest.postgres`` checks it: unreachable is a skip, or a
failure under ``AGENTPAY_TEST_REQUIRE_DOCKER=1``.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
import redis

from .conftest import REPO_ROOT, REQUIRE_DOCKER_VARIABLE, _docker_unavailable_reason

REDIS_IMAGE = "redis:7.4.12-alpine"
"""Keep in step with the redis image in compose.yaml (asserted below)."""


@dataclass(frozen=True)
class RedisInstance:
    container: Any
    host: str
    port: int

    def client(self) -> redis.Redis:
        """A plain client for setting up and inspecting counters; not the API's client."""
        return redis.Redis(host=self.host, port=self.port, socket_timeout=5)

    def stop(self) -> None:
        self.container.get_wrapped_container().stop(timeout=1)

    def pause(self) -> None:
        """Connections stay open and nothing answers: the slow-Redis case."""
        self.container.get_wrapped_container().pause()

    def unpause(self) -> None:
        self.container.get_wrapped_container().unpause()


def _require_docker() -> None:
    reason = _docker_unavailable_reason()
    if reason is not None:
        if os.environ.get(REQUIRE_DOCKER_VARIABLE) == "1":
            pytest.fail(f"{REQUIRE_DOCKER_VARIABLE}=1 but {reason}", pytrace=False)
        pytest.skip(f"rate-limit tests need Docker: {reason}")


def _started() -> Iterator[RedisInstance]:
    _require_docker()
    from testcontainers.community.redis import RedisContainer

    container = RedisContainer(REDIS_IMAGE)
    container.with_kwargs(mem_limit="128m")
    with container:
        yield RedisInstance(
            container=container,
            host=container.get_container_host_ip(),
            port=int(container.get_exposed_port(6379)),
        )


@pytest.fixture(scope="module")
def redis_server() -> Iterator[RedisInstance]:
    yield from _started()


@pytest.fixture
def disposable_redis() -> Iterator[RedisInstance]:
    yield from _started()


def compose_redis_image() -> str:
    for line in (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("image: redis:"):
            return stripped.removeprefix("image: ")
    raise AssertionError("compose.yaml has no redis image")
