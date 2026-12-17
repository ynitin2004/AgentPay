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
from agentpay.application.create_tenant import CreateTenant
from agentpay.application.get_agent import GetAgent
from agentpay.application.list_agents import ListAgents
from agentpay.application.ports import (
    AUTHENTICATION_UNAVAILABLE_PRINCIPAL_TYPES,
    AuthenticationUnavailableCause,
    AuthenticationUnavailableCounter,
    CredentialKeyring,
    RejectionRecordFailureCounter,
    RejectionRecordTable,
    SecurityEventCounter,
)
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.update_agent import UpdateAgent
from agentpay.audit.records import SecurityEventReason
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.readiness import (
    ReadinessCheck,
    ReadinessReport,
    check_readiness,
    tcp_readiness_checks,
)
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import AuthenticationMetrics
from apps.api.auth import AgentAuthentication, AgentAuthServices, HumanAccess
from apps.api.errors import install_error_handlers
from apps.api.health import ReadinessProbe, health_router
from apps.api.middleware import RequestContextMiddleware
from apps.api.routers.agents import agents_router
from apps.api.routers.tenants import tenants_router
from apps.api.services import IdentityAdminServices


def readiness_probe(checks: Sequence[ReadinessCheck], timeout_seconds: float) -> ReadinessProbe:
    async def probe() -> ReadinessReport:
        return await check_readiness(checks, timeout_seconds)

    return probe


def authentication_metrics() -> AuthenticationMetrics:
    """The three ADR-070 counters on one private registry, with the closed label catalogues."""
    return AuthenticationMetrics.with_private_registry(
        reasons=[reason.value for reason in SecurityEventReason],
        principal_types=[kind.value for kind in AUTHENTICATION_UNAVAILABLE_PRINCIPAL_TYPES],
        causes=[cause.value for cause in AuthenticationUnavailableCause],
        tables=[table.value for table in RejectionRecordTable],
    )


def agent_auth_services(
    uow_factory: UnitOfWorkFactory,
    keyring: CredentialKeyring,
    counter: SecurityEventCounter,
    *,
    unavailable: AuthenticationUnavailableCounter,
    record_failures: RejectionRecordFailureCounter,
) -> AgentAuthServices:
    """Wire agent authentication (DATA_MODEL §9.6) and post-authentication rejections (§9.8)."""
    clock = SystemClock()
    ids = UuidV7Generator()
    rejections = AuthenticationRejections(uow_factory, clock, ids, counter, record_failures)
    return AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(uow_factory, clock, keyring, rejections), rejections, unavailable
        ),
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures),
    )


def identity_admin_services(
    uow_factory: UnitOfWorkFactory,
    keyring: CredentialKeyring,
    record_failures: RejectionRecordFailureCounter,
) -> IdentityAdminServices:
    """Wire the tenant and agent administration use cases (DATA_MODEL §9.1-§9.5, §9.9)."""
    clock = SystemClock()
    ids = UuidV7Generator()
    secrets = TokenSecretGenerator()
    return IdentityAdminServices(
        create_tenant=CreateTenant(uow_factory, clock, ids),
        register_agent=RegisterAgent(uow_factory, clock, ids, secrets, keyring),
        list_agents=ListAgents(uow_factory, clock),
        get_agent=GetAgent(uow_factory, clock),
        update_agent=UpdateAgent(uow_factory, clock, ids),
        rotate_credential=RotateCredential(uow_factory, clock, ids, secrets, keyring),
        revoke_agent=RevokeAgent(uow_factory, clock, ids),
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures),
    )


def create_app(
    settings: Settings,
    readiness_checks: Sequence[ReadinessCheck] | None = None,
    agent_auth: AgentAuthServices | None = None,
    identity_admin: IdentityAdminServices | None = None,
) -> FastAPI:
    """Build the API. ``readiness_checks`` defaults to TCP checks of the configured dependencies.

    ``agent_auth`` is what every endpoint authenticates with; without it they answer
    ``503 authentication_unavailable`` (fail closed). The human-only endpoints also need
    ``identity_admin`` and fail closed the same way without it. The process entrypoint always
    supplies both. ``app.state.human_access`` is the ``HumanAccess`` whose dependencies the
    routes use: the one seam where a test substitutes an authorised human.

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
    human_access = HumanAccess(agent_auth if identity_admin is not None else None)
    app.state.human_access = human_access
    app.include_router(tenants_router(human_access.platform_admin, identity_admin))
    app.include_router(
        agents_router(
            AgentAuthentication(agent_auth).principal, human_access.tenant_admin, identity_admin
        )
    )
    return app
