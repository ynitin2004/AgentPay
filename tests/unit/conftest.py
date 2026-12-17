from __future__ import annotations

from collections.abc import Callable, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app


@pytest.fixture(autouse=True)
def _ignore_local_dotenv(monkeypatch: pytest.MonkeyPatch) -> None:
    # Settings reads ./.env. A developer's local file must not change unit-test results, so
    # Settings reads no dotenv file here unless a test turns it back on (test_settings.py).
    monkeypatch.setitem(Settings.model_config, "env_file", None)


async def reachable() -> None:
    return None


def all_reachable() -> list[ReadinessCheck]:
    return [
        ReadinessCheck("postgres", reachable),
        ReadinessCheck("redis", reachable),
        ReadinessCheck("redpanda", reachable),
    ]


@pytest.fixture
def settings() -> Settings:
    return Settings(environment="test", readiness_timeout_seconds=0.2)


@pytest.fixture
def make_client(settings: Settings) -> Iterator[Callable[..., TestClient]]:
    clients: list[TestClient] = []

    def _make(
        checks: list[ReadinessCheck] | None = None,
        configure: Callable[[FastAPI], None] | None = None,
    ) -> TestClient:
        app = create_app(
            settings, readiness_checks=checks if checks is not None else all_reachable()
        )
        if configure is not None:
            configure(app)
        # raise_server_exceptions=False: assert on what a real client receives, not on the raise.
        client = TestClient(app, raise_server_exceptions=False)
        clients.append(client)
        return client

    yield _make
    for client in clients:
        client.close()
