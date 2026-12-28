"""A real Redpanda broker for integration tests (M6-02d; ADR-005, ADR-139).

Same image as ``compose.yaml`` (asserted by ``test_broker_producer.py``), started small
(``--smp 1 --memory 512M --overprovisioned``) so it fits beside the session PostgreSQL. Broker
auto-create is switched off after start, as M6-15 does for Compose, so a topic exists only if
``ensure_topics`` made it.

A test module wraps ``start_redpanda()`` in its own module-scoped fixture, so each module meets
a broker with no topics. A test that stops its broker starts its own with ``start_redpanda()``.
"""

from __future__ import annotations

import contextlib
import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from textwrap import dedent
from typing import Any

import pytest

from agentpay.infrastructure.settings import Settings

from .conftest import REQUIRE_DOCKER_VARIABLE, _docker_unavailable_reason

# Keep in step with the redpanda image in compose.yaml.
REDPANDA_IMAGE = "docker.redpanda.com/redpandadata/redpanda:v26.3.2"
STARTUP_TIMEOUT_SECONDS = 90
CONTAINER_MEMORY_LIMIT = "1g"


@dataclass(frozen=True)
class RedpandaInstance:
    container: Any
    bootstrap_servers: str

    def settings(self, **overrides: object) -> Settings:
        values: dict[str, object] = {
            "environment": "test",
            "redpanda_bootstrap_servers": self.bootstrap_servers,
        }
        values.update(overrides)
        return Settings(_env_file=None, **values)  # type: ignore[arg-type,call-arg]

    def stop(self) -> None:
        """Stop the broker process (``docker stop``); the container is removed on exit."""
        self.container.get_wrapped_container().stop(timeout=5)

    def consumer_config(self) -> dict[str, str | bool]:
        return {
            "bootstrap.servers": self.bootstrap_servers,
            "group.id": f"agentpay-test-{uuid.uuid4()}",
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
        }


def _require_docker() -> None:
    reason = _docker_unavailable_reason()
    if reason is not None:
        if os.environ.get(REQUIRE_DOCKER_VARIABLE) == "1":
            pytest.fail(f"{REQUIRE_DOCKER_VARIABLE}=1 but {reason}", pytrace=False)
        pytest.skip(f"broker tests need Docker: {reason}")


def _host(container: Any) -> str:
    # librdkafka may resolve "localhost" to ::1 first; the published port is bound on IPv4.
    host = str(container.get_container_host_ip())
    return "127.0.0.1" if host == "localhost" else host


@contextlib.contextmanager
def start_redpanda() -> Iterator[RedpandaInstance]:
    _require_docker()
    from testcontainers.community.kafka import RedpandaContainer

    class SmallRedpanda(RedpandaContainer):
        """The library's start script with a small memory reservation and our advertised host."""

        def tc_start(self) -> None:
            port = self.get_exposed_port(self.redpanda_port)
            script = dedent(
                f"""
                #!/bin/bash
                /usr/bin/rpk redpanda start --mode dev-container --smp 1 --memory 512M \
                --reserve-memory 0M --overprovisioned \
                --kafka-addr PLAINTEXT://0.0.0.0:29092,OUTSIDE://0.0.0.0:9092 \
                --advertise-kafka-addr PLAINTEXT://127.0.0.1:29092,OUTSIDE://{_host(self)}:{port}
                """
            ).strip()
            self.create_file(script.encode("utf-8"), RedpandaContainer.TC_START_SCRIPT)

    # Through the constructor: with_kwargs() would replace the kwargs that carry the library's
    # ``entrypoint="sh"``, and the image's own entrypoint would then run ``rpk -c ...``.
    container = SmallRedpanda(REDPANDA_IMAGE, mem_limit=CONTAINER_MEMORY_LIMIT)
    try:
        # Inside the try: a container that fails to start is still removed.
        container.start(timeout=STARTUP_TIMEOUT_SECONDS)
        exit_code, output = container.exec(
            ["rpk", "cluster", "config", "set", "auto_create_topics_enabled", "false"]
        )
        assert exit_code == 0, f"rpk cluster config set exited {exit_code}: {output!r}"
        port = container.get_exposed_port(container.redpanda_port)
        yield RedpandaInstance(container=container, bootstrap_servers=f"{_host(container)}:{port}")
    finally:
        container.stop()
