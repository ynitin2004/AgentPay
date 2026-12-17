"""FastAPI application factory: the API's composition root.

This is the only API module allowed to import ``agentpay.infrastructure`` besides the process
entrypoint (ADR-049, contract 7). It builds the adapters and injects them into the routers.
"""

from __future__ import annotations

from collections.abc import Sequence

from fastapi import FastAPI

from agentpay.infrastructure.readiness import (
    ReadinessCheck,
    ReadinessReport,
    check_readiness,
    tcp_readiness_checks,
)
from agentpay.infrastructure.settings import Settings
from apps.api.errors import install_error_handlers
from apps.api.health import ReadinessProbe, health_router
from apps.api.middleware import RequestContextMiddleware


def readiness_probe(checks: Sequence[ReadinessCheck], timeout_seconds: float) -> ReadinessProbe:
    async def probe() -> ReadinessReport:
        return await check_readiness(checks, timeout_seconds)

    return probe


def create_app(
    settings: Settings, readiness_checks: Sequence[ReadinessCheck] | None = None
) -> FastAPI:
    """Build the API. ``readiness_checks`` defaults to TCP checks of the configured dependencies.

    Raises ``ValueError`` if ``readiness_checks`` is empty: ``/readyz`` must check at least one
    dependency, or it would report ready with nothing verified.
    """
    checks = tcp_readiness_checks(settings) if readiness_checks is None else readiness_checks
    if not checks:
        raise ValueError("the API needs at least one readiness check")
    app = FastAPI(title="AgentPay Gateway API", version="0.0.0")
    install_error_handlers(app)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(health_router(readiness_probe(checks, settings.readiness_timeout_seconds)))
    return app
