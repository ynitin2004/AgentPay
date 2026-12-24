"""Liveness and readiness endpoints.

The router knows nothing about how readiness is checked: the composition root (``app.py``)
injects a probe, so this module never imports ``agentpay.infrastructure`` (ADR-049, contract 7).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Protocol

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response

from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode, ProblemDetails
from agentpay.observability.correlation import current_correlation_id
from apps.api.errors import problem_response

_NO_STORE = {"Cache-Control": "no-store"}


class ReadinessOutcome(Protocol):
    """Result of one readiness probe: which dependencies answered and which did not."""

    @property
    def ready(self) -> bool: ...

    @property
    def reachable(self) -> tuple[str, ...]: ...

    @property
    def unreachable(self) -> tuple[str, ...]: ...


ReadinessProbe = Callable[[], Awaitable[ReadinessOutcome]]
"""Checks every dependency once. Must not raise: an unreachable dependency is a result."""


def health_router(probe: ReadinessProbe) -> APIRouter:
    router = APIRouter(tags=["operational"])

    @router.get("/healthz", summary="Liveness: the process is up. Checks no dependency.")
    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"}, headers=_NO_STORE)

    @router.get(
        "/readyz",
        summary="Readiness: PostgreSQL, Redis, and Redpanda are all reachable.",
        responses={
            503: {"description": "A dependency is unreachable", "content": {PROBLEM_MEDIA_TYPE: {}}}
        },
    )
    async def readyz() -> JSONResponse:
        report = await probe()
        if report.ready:
            return JSONResponse(
                {
                    "status": "ready",
                    "dependencies": {name: "reachable" for name in report.reachable},
                },
                headers=_NO_STORE,
            )
        problem = ProblemDetails(
            code=ProblemCode.SERVICE_NOT_READY,
            status=503,
            detail="Unreachable dependencies: " + ", ".join(report.unreachable) + ".",
            correlation_id=current_correlation_id(),
            extensions={"unavailable_dependencies": list(report.unreachable)},
        )
        return problem_response(problem, headers=_NO_STORE)

    return router


MetricsRenderer = Callable[[], tuple[bytes, str]]
"""The Prometheus exposition of the process registry and its content type."""


def metrics_router(render: MetricsRenderer) -> APIRouter:
    """``GET /metrics`` (M6-07). Unauthenticated like ``/healthz``: every label set is closed
    and carries no tenant data (``docs/OBSERVABILITY.md``). Compose reaches it on the internal
    network; a hosted deployment must not route it from the public listener (M9)."""
    router = APIRouter(tags=["operational"])

    @router.get("/metrics", summary="Prometheus metrics of this API process.")
    def metrics() -> Response:
        body, content_type = render()
        return Response(content=body, media_type=content_type, headers=_NO_STORE)

    return router
