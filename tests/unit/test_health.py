from __future__ import annotations

import asyncio
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import CheckFunction, ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app

PROBLEM_JSON = "application/problem+json"


async def _reachable() -> None:
    return None


async def _refused() -> None:
    raise ConnectionRefusedError("connection refused")


def _checks(**overrides: CheckFunction) -> list[ReadinessCheck]:
    names = ("postgres", "redis", "redpanda")
    return [ReadinessCheck(n, overrides.get(n, _reachable)) for n in names]


def test_healthz_is_ok_without_touching_dependencies(
    make_client: Callable[..., TestClient],
) -> None:
    calls: list[str] = []

    async def recording() -> None:
        calls.append("called")
        raise ConnectionRefusedError

    client = make_client(checks=[ReadinessCheck("postgres", recording)])

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert calls == []


def test_readyz_is_200_when_every_dependency_is_reachable(
    make_client: Callable[..., TestClient],
) -> None:
    response = make_client(checks=_checks()).get("/readyz")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "dependencies": {"postgres": "reachable", "redis": "reachable", "redpanda": "reachable"},
    }
    assert response.headers["cache-control"] == "no-store"


def test_readyz_is_503_problem_naming_the_unreachable_dependency(
    make_client: Callable[..., TestClient],
) -> None:
    response = make_client(checks=_checks(redis=_refused)).get("/readyz")

    assert response.status_code == 503
    assert response.headers["content-type"] == PROBLEM_JSON
    body = response.json()
    assert body["type"] == "urn:agentpay:problem:service-not-ready"
    assert body["title"] == "Service not ready"
    assert body["status"] == 503
    assert body["code"] == "service_not_ready"
    assert body["unavailable_dependencies"] == ["redis"]
    assert "redis" in body["detail"]
    assert "postgres" not in body["detail"]


def test_readyz_lists_every_unreachable_dependency(make_client: Callable[..., TestClient]) -> None:
    response = make_client(checks=_checks(postgres=_refused, redpanda=_refused)).get("/readyz")

    assert response.status_code == 503
    assert response.json()["unavailable_dependencies"] == ["postgres", "redpanda"]


def test_readyz_never_echoes_connection_details_from_a_failing_check(
    make_client: Callable[..., TestClient],
) -> None:
    async def leaky() -> None:
        raise OSError("could not connect to postgresql://agentpay:s3cr3t-pw@db.internal:5432/app")

    response = make_client(checks=_checks(postgres=leaky)).get("/readyz")

    assert response.status_code == 503
    for fragment in ("s3cr3t-pw", "postgresql://", "db.internal", "5432"):
        assert fragment not in response.text


def test_readyz_treats_a_hanging_dependency_as_unreachable(
    make_client: Callable[..., TestClient],
) -> None:
    async def hangs() -> None:
        await asyncio.sleep(30)

    response = make_client(checks=_checks(redpanda=hangs)).get("/readyz")

    assert response.status_code == 503
    assert response.json()["unavailable_dependencies"] == ["redpanda"]


def test_the_app_refuses_to_build_with_no_readiness_checks(settings: Settings) -> None:
    # A readiness endpoint that checks nothing would report ready with no dependency at all.
    with pytest.raises(ValueError, match="at least one readiness check"):
        create_app(settings, readiness_checks=[])


def test_readyz_fails_closed_when_a_check_has_a_bug(
    make_client: Callable[..., TestClient],
) -> None:
    async def broken() -> None:
        raise RuntimeError("bug in the check")

    response = make_client(checks=_checks(postgres=broken)).get("/readyz")

    assert response.status_code == 503
    assert response.json()["unavailable_dependencies"] == ["postgres"]
