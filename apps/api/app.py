"""FastAPI application factory: the API's composition root.

This is the only API module allowed to import ``agentpay.infrastructure`` besides the process
entrypoint (ADR-049, contract 7). It builds the adapters and injects them into the routers.
"""

from __future__ import annotations

from collections.abc import Sequence

from fastapi import FastAPI

from agentpay.application.authenticate_agent import AuthenticateAgent
from agentpay.application.authenticate_request import AuthenticateAgentRequest
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.ports import CredentialKeyring, SecurityEventCounter
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.readiness import (
    ReadinessCheck,
    ReadinessReport,
    check_readiness,
    dependency_readiness_checks,
)
from agentpay.infrastructure.settings import Settings
from apps.api.auth import AgentAuthentication, AgentAuthServices
from apps.api.errors import install_error_handlers
from apps.api.health import ReadinessProbe, health_router
from apps.api.middleware import RequestContextMiddleware
from apps.api.request_size import RequestBodyLimitMiddleware
from apps.api.routers.agents import agents_router


def readiness_probe(checks: Sequence[ReadinessCheck], timeout_seconds: float) -> ReadinessProbe:
    async def probe() -> ReadinessReport:
        return await check_readiness(checks, timeout_seconds)

    return probe


def agent_auth_services(
    uow_factory: UnitOfWorkFactory, keyring: CredentialKeyring, counter: SecurityEventCounter
) -> AgentAuthServices:
    """Wire agent authentication (DATA_MODEL §9.6) and post-authentication rejections (§9.8)."""
    clock = SystemClock()
    ids = UuidV7Generator()
    rejections = AuthenticationRejections(uow_factory, clock, ids, counter)
    return AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(uow_factory, clock, keyring, rejections), rejections
        ),
        record_rejection=RecordRejection(uow_factory, clock, ids),
    )


def create_app(
    settings: Settings,
    readiness_checks: Sequence[ReadinessCheck] | None = None,
    agent_auth: AgentAuthServices | None = None,
) -> FastAPI:
    """Build the API. ``readiness_checks`` defaults to ``dependency_readiness_checks``.

    ``agent_auth`` is what agent endpoints authenticate with; without it they answer
    ``503 authentication_unavailable`` (fail closed). The process entrypoint always supplies it.

    Raises ``ValueError`` if ``readiness_checks`` is empty: ``/readyz`` must check at least one
    dependency, or it would report ready with nothing verified.
    """
    checks = dependency_readiness_checks(settings) if readiness_checks is None else readiness_checks
    if not checks:
        raise ValueError("the API needs at least one readiness check")
    app = FastAPI(title="AgentPay Gateway API", version="0.0.0")
    install_error_handlers(app)
    # Added first, so it runs inside RequestContextMiddleware and its 413 carries the
    # correlation ID.
    app.add_middleware(
        RequestBodyLimitMiddleware, max_bytes=settings.max_request_body_bytes, router=app.router
    )
    app.add_middleware(RequestContextMiddleware)
    app.include_router(health_router(readiness_probe(checks, settings.readiness_timeout_seconds)))
    app.include_router(agents_router(AgentAuthentication(agent_auth).principal))
    return app
