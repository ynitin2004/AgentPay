"""FastAPI application factory: the API's composition root.

This is the only API module allowed to import ``agentpay.infrastructure`` besides the process
entrypoint (ADR-049, contract 7). It builds the adapters and injects them into the routers.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence

from fastapi import FastAPI
from fastapi.telemetry import TelemetryConfig

from agentpay.application.approve_purchase_request import ApprovePurchaseRequest
from agentpay.application.authenticate_agent import AuthenticateAgent
from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.authenticate_request import AuthenticateAgentRequest
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.create_policy_version import CreatePolicyVersion
from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.application.create_tenant import CreateTenant
from agentpay.application.deny_purchase_request import DenyPurchaseRequest
from agentpay.application.disable_webhook_endpoint import DisableWebhookEndpoint
from agentpay.application.execute_grant import ExecuteGrant
from agentpay.application.get_agent import GetAgent
from agentpay.application.get_current_policy import GetCurrentPolicy
from agentpay.application.get_execution import GetExecution
from agentpay.application.get_purchase_request import GetPurchaseRequest
from agentpay.application.issue_grant import IssueGrant
from agentpay.application.list_agents import ListAgents
from agentpay.application.list_allowed_merchants import ListAllowedMerchants
from agentpay.application.list_approval_queue import ListApprovalQueue
from agentpay.application.list_audit_events import ListAuditEvents
from agentpay.application.list_policy_versions import ListPolicyVersions
from agentpay.application.list_purchase_requests import ListPurchaseRequests
from agentpay.application.list_webhook_deliveries import ListWebhookDeliveries
from agentpay.application.list_webhook_endpoints import GetWebhookEndpoint, ListWebhookEndpoints
from agentpay.application.ports import (
    AUTHENTICATION_UNAVAILABLE_PRINCIPAL_TYPES,
    AuthenticationUnavailableCause,
    AuthenticationUnavailableCounter,
    CredentialKeyring,
    GrantKeyring,
    HumanTokenVerifier,
    RejectionRecordFailureCounter,
    RejectionRecordTable,
    SecurityEventCounter,
    WebhookSecretBox,
)
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.register_webhook_endpoint import RegisterWebhookEndpoint
from agentpay.application.repositories import AuditEventReader
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.revoke_grant import RevokeGrant
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.rotate_webhook_secret import RotateWebhookSecret
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.update_agent import UpdateAgent
from agentpay.audit.records import SecurityEventReason
from agentpay.authorization.lifetime import DEFAULT_GRANT_TTL_SECONDS
from agentpay.identity.human_access import HumanAuthority
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.rate_limit import rate_limit_counter_from_settings
from agentpay.infrastructure.readiness import (
    ReadinessCheck,
    ReadinessReport,
    check_readiness,
    dependency_readiness_checks,
)
from agentpay.infrastructure.settings import DEFAULT_RESERVATION_TTL_SECONDS, Settings
from agentpay.infrastructure.webhook_secret_box import SigningSecrets
from agentpay.observability.metrics import (
    AuthenticationMetrics,
    HttpMetrics,
    RateLimitMetrics,
    render_metrics,
)
from agentpay.observability.tracing import HttpServerTracing
from apps.api.auth import AgentAuthentication, AgentAuthServices, HumanAccess, ReaderAccess
from apps.api.errors import install_error_handlers
from apps.api.grant_schemas import render_execution
from apps.api.health import ReadinessProbe, health_router, metrics_router
from apps.api.middleware import RequestContextMiddleware
from apps.api.purchase_schemas import render_purchase_request
from apps.api.rate_limits import (
    PRINCIPAL_TYPES,
    RateLimitClass,
    RateLimiter,
    check_route_classes,
)
from apps.api.request_size import RequestBodyLimitMiddleware
from apps.api.routers.agents import agents_router
from apps.api.routers.approvals import approvals_router
from apps.api.routers.audit_events import audit_events_router
from apps.api.routers.authorizations import authorizations_router
from apps.api.routers.executions import executions_router
from apps.api.routers.humans import humans_router
from apps.api.routers.policies import policies_router
from apps.api.routers.purchase_requests import purchase_requests_router
from apps.api.routers.tenants import tenants_router
from apps.api.routers.webhook_endpoints import webhook_endpoints_router
from apps.api.services import (
    AuditServices,
    GrantServices,
    IdentityAdminServices,
    PolicyServices,
    PurchaseServices,
    WebhookServices,
)

_NATIVE_TELEMETRY_OFF: TelemetryConfig = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "operation_spans": False,
    "auto_configure": False,
}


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
    human_verifier: HumanTokenVerifier,
) -> AgentAuthServices:
    """Wire request authentication, agents and humans (DATA_MODEL §9.6, §9.7), and
    post-authentication rejections (§9.8). ``human_verifier`` comes from
    ``human_token_verifier_from_settings``, which the process entrypoint calls at startup."""
    clock = SystemClock()
    ids = UuidV7Generator()
    rejections = AuthenticationRejections(uow_factory, clock, ids, counter, record_failures)
    return AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(uow_factory, clock, keyring, rejections),
            rejections,
            unavailable,
            human=AuthenticateHuman(uow_factory, human_verifier),
        ),
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures, counter),
    )


def identity_admin_services(
    uow_factory: UnitOfWorkFactory,
    keyring: CredentialKeyring,
    record_failures: RejectionRecordFailureCounter,
    counter: SecurityEventCounter,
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
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures, counter),
    )


def policy_services(
    uow_factory: UnitOfWorkFactory,
    record_failures: RejectionRecordFailureCounter,
    counter: SecurityEventCounter,
) -> PolicyServices:
    """Wire the policy use cases (DATA_MODEL §16.9, API_SPEC §6.11-§6.13)."""
    clock = SystemClock()
    ids = UuidV7Generator()
    return PolicyServices(
        create_policy_version=CreatePolicyVersion(uow_factory, clock, ids),
        get_current_policy=GetCurrentPolicy(uow_factory, clock),
        list_policy_versions=ListPolicyVersions(uow_factory, clock),
        list_allowed_merchants=ListAllowedMerchants(uow_factory, clock),
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures, counter),
    )


def purchase_services(
    uow_factory: UnitOfWorkFactory,
    record_failures: RejectionRecordFailureCounter,
    counter: SecurityEventCounter,
    *,
    reservation_ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
) -> PurchaseServices:
    """Wire the purchase-request and approval use cases (DATA_MODEL §16.8, §17.5, §18.8,
    API_SPEC §6.14, §16). The process entrypoint passes ``Settings.reservation_ttl_seconds``;
    the default is ADR-094's."""
    clock = SystemClock()
    ids = UuidV7Generator()
    return PurchaseServices(
        create_purchase_request=CreatePurchaseRequest(
            uow_factory,
            clock,
            ids,
            render_purchase_request,
            reservation_ttl_seconds=reservation_ttl_seconds,
        ),
        list_purchase_requests=ListPurchaseRequests(uow_factory, clock),
        get_purchase_request=GetPurchaseRequest(uow_factory, clock),
        # Approve and deny answer a human, so the stored 200 shows approver and note (§16.2).
        approve_purchase_request=ApprovePurchaseRequest(
            uow_factory, clock, ids, render_purchase_request
        ),
        deny_purchase_request=DenyPurchaseRequest(uow_factory, clock, ids, render_purchase_request),
        list_approval_queue=ListApprovalQueue(uow_factory, clock),
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures, counter),
    )


def grant_services(
    uow_factory: UnitOfWorkFactory,
    keyring: GrantKeyring,
    record_failures: RejectionRecordFailureCounter,
    counter: SecurityEventCounter,
    *,
    grant_ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
) -> GrantServices:
    """Wire issue, execute, revoke and the execution read (DATA_MODEL §19.9, API_SPEC
    §17.3-§17.6). ``keyring`` comes from ``grant_keyring_from_settings``, which the process
    entrypoint calls at startup (ADR-124); ``grant_ttl_seconds`` outside 30-3600 raises
    ``ValueError`` here (ADR-114)."""
    clock = SystemClock()
    ids = UuidV7Generator()
    return GrantServices(
        issue_grant=IssueGrant(
            uow_factory,
            clock,
            ids,
            TokenSecretGenerator(),
            keyring,
            grant_ttl_seconds=grant_ttl_seconds,
        ),
        execute_grant=ExecuteGrant(uow_factory, clock, ids, keyring, render_execution),
        revoke_grant=RevokeGrant(uow_factory, clock, ids),
        get_execution=GetExecution(uow_factory),
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures, counter),
    )


def audit_services(
    uow_factory: UnitOfWorkFactory,
    reader: AuditEventReader,
    record_failures: RejectionRecordFailureCounter,
    counter: SecurityEventCounter,
) -> AuditServices:
    """Wire the audit-history read (API_SPEC §19, ADR-169). ``reader`` is the process
    entrypoint's ``SqlAuditEventReader``; ``uow_factory`` writes the rejections."""
    return AuditServices(
        list_audit_events=ListAuditEvents(reader),
        record_rejection=RecordRejection(
            uow_factory, SystemClock(), UuidV7Generator(), record_failures, counter
        ),
    )


def webhook_services(
    uow_factory: UnitOfWorkFactory,
    box: WebhookSecretBox,
    record_failures: RejectionRecordFailureCounter,
    counter: SecurityEventCounter,
    *,
    local_hosts: frozenset[str],
) -> WebhookServices:
    """Wire the webhook-endpoint use cases (API_SPEC §21.2-§21.5, DATA_MODEL §22.6). ``box`` comes
    from ``webhook_secret_box_from_values``, which the process entrypoint calls at startup
    (ADR-179, F-129); ``local_hosts`` is ``Settings.webhook_local_host_names``."""
    clock = SystemClock()
    ids = UuidV7Generator()
    secrets = SigningSecrets()
    return WebhookServices(
        register_webhook_endpoint=RegisterWebhookEndpoint(
            uow_factory, clock, ids, secrets, box, local_hosts=local_hosts
        ),
        list_webhook_endpoints=ListWebhookEndpoints(uow_factory, clock),
        get_webhook_endpoint=GetWebhookEndpoint(uow_factory, clock),
        disable_webhook_endpoint=DisableWebhookEndpoint(uow_factory, clock, ids),
        rotate_webhook_secret=RotateWebhookSecret(uow_factory, clock, ids, secrets, box),
        list_webhook_deliveries=ListWebhookDeliveries(uow_factory),
        record_rejection=RecordRejection(uow_factory, clock, ids, record_failures, counter),
    )


def rate_limit_metrics(metrics: AuthenticationMetrics) -> RateLimitMetrics:
    """The two ADR-145 counters on the process registry, with the closed label sets."""
    return RateLimitMetrics(
        metrics.registry, [limit_class.value for limit_class in RateLimitClass], PRINCIPAL_TYPES
    )


def rate_limiter(settings: Settings, metrics: AuthenticationMetrics) -> RateLimiter:
    """The ADR-145 limiter with the configured backend (``disabled`` gives a limiter that
    skips step 3a). A hosted environment with any backend but ``redis`` raises
    ``RateLimitConfigurationError`` (F-110)."""
    return RateLimiter(rate_limit_counter_from_settings(settings), rate_limit_metrics(metrics))


def create_app(
    settings: Settings,
    readiness_checks: Sequence[ReadinessCheck] | None = None,
    agent_auth: AgentAuthServices | None = None,
    identity_admin: IdentityAdminServices | None = None,
    policies: PolicyServices | None = None,
    purchases: PurchaseServices | None = None,
    grants: GrantServices | None = None,
    http_metrics: HttpMetrics | None = None,
    limiter: RateLimiter | None = None,
    audits: AuditServices | None = None,
    webhooks: WebhookServices | None = None,
) -> FastAPI:
    """Build the API. ``readiness_checks`` defaults to ``dependency_readiness_checks``.

    Every request gets a SERVER span (a no-op unless the process configured tracing). With
    ``http_metrics`` the request metrics are recorded and ``GET /metrics`` exposes
    ``http_metrics.registry`` (M6-07); the process entrypoint always passes it.

    ``limiter`` is §1.6 step 3a (ADR-145), run after authentication on every ``/v1`` route;
    none passed means none runs. The process entrypoint always passes one (``rate_limiter``).
    Raises ``ValueError`` when a ``/v1`` route has no rate-limit class (API_SPEC §18.2).

    ``agent_auth`` is what every endpoint authenticates with; without it they answer
    ``503 authentication_unavailable`` (fail closed). The human-only endpoints also need
    ``identity_admin`` (tenants and agents) or ``policies`` (policy endpoints and the agent's own
    allow-list, ``GET /v1/agents/me/allowed-merchants``), and the
    purchase-request endpoint ``purchases``, the grant and execution endpoints ``grants``, the
    audit-history endpoint ``audits``, and the webhook-endpoint routes ``webhooks``; each fails
    closed the same way without it.
    ``GET /v1/humans/me`` needs only ``agent_auth``. The process entrypoint always supplies all
    of them.

    Raises ``ValueError`` if ``readiness_checks`` is empty: ``/readyz`` must check at least one
    dependency, or it would report ready with nothing verified.
    """
    checks = dependency_readiness_checks(settings) if readiness_checks is None else readiness_checks
    if not checks:
        raise ValueError("the API needs at least one readiness check")
    if agent_auth is not None and limiter is not None:
        agent_auth = dataclasses.replace(agent_auth, rate_limit=limiter)
    # FastAPI's native OpenTelemetry (on by default) records the raw path, exception messages
    # and stack traces: off. HttpServerTracing is the only instrumentation (M6-07).
    app = FastAPI(title="AgentPay Gateway API", version="0.0.0", telemetry=_NATIVE_TELEMETRY_OFF)
    install_error_handlers(app)
    # Added first, so it runs inside RequestContextMiddleware and its 413 carries the
    # correlation ID.
    app.add_middleware(
        RequestBodyLimitMiddleware, max_bytes=settings.max_request_body_bytes, router=app.router
    )
    app.add_middleware(RequestContextMiddleware)
    # Outermost: times everything, and reads the correlation ID the middleware above set.
    app.add_middleware(
        HttpServerTracing,
        observer=http_metrics,
        quiet_routes=frozenset({"/healthz", "/metrics"}),
    )
    app.include_router(health_router(readiness_probe(checks, settings.readiness_timeout_seconds)))
    if http_metrics is not None:
        registry = http_metrics.registry
        app.include_router(metrics_router(lambda: render_metrics(registry)))
    human_access = HumanAccess(agent_auth if identity_admin is not None else None)
    app.include_router(tenants_router(human_access.platform_admin, identity_admin))
    # ADR-173, OQ-M8-2: the agent's own allow-list needs purchase:create and the policy reads.
    allow_list_agent = AgentAuthentication(agent_auth if policies is not None else None).context(
        Scope.PURCHASE_CREATE
    )
    app.include_router(
        agents_router(
            AgentAuthentication(agent_auth).principal,
            human_access.tenant_admin,
            identity_admin,
            allow_list_agent,
            policies,
        )
    )
    policy_access = HumanAccess(agent_auth if policies is not None else None)
    app.include_router(policies_router(policy_access.tenant_admin, policies))
    purchase_auth = agent_auth if purchases is not None else None
    purchase_access = AgentAuthentication(purchase_auth)
    # ADR-083 (2): an agent reads its own requests; tenant admins and approvers read all.
    purchase_reader = ReaderAccess(purchase_auth).agent_or_human(
        Scope.PURCHASE_READ,
        (HumanAuthority.TENANT_ADMIN, HumanAuthority.APPROVER),
        reported=HumanAuthority.APPROVER,
    )
    # OQ-M4-1 (ADR-099): approver only; no agent scope and no other role reaches these.
    approver_access = HumanAccess(purchase_auth).approver
    app.include_router(approvals_router(approver_access, purchases))
    grant_auth = agent_auth if grants is not None else None
    # ADR-113: only the owning agent issues and executes (the use cases scope by agent).
    grant_agent = AgentAuthentication(grant_auth).context(Scope.EXECUTION_CREATE)
    grant_reader = ReaderAccess(grant_auth)
    app.include_router(
        purchase_requests_router(
            purchase_access.context(Scope.PURCHASE_CREATE),
            purchase_reader,
            approver_access,
            purchases,
            grant_agent,
            grants,
        )
    )
    # ADR-115: the bound agent, or a tenant admin or approver of its tenant, may revoke.
    app.include_router(
        authorizations_router(
            grant_agent,
            grant_reader.agent_or_human(
                Scope.EXECUTION_CREATE,
                (HumanAuthority.TENANT_ADMIN, HumanAuthority.APPROVER),
                reported=HumanAuthority.APPROVER,
            ),
            grants,
        )
    )
    # ADR-125: an agent reads its own executions; tenant admins and approvers read all.
    app.include_router(
        executions_router(
            grant_reader.agent_or_human(
                Scope.EXECUTION_READ,
                (HumanAuthority.TENANT_ADMIN, HumanAuthority.APPROVER),
                reported=HumanAuthority.APPROVER,
            ),
            grants,
        )
    )
    # ADR-167: tenant admins read every row, approvers purchase and hold rows only.
    audit_access = HumanAccess(agent_auth if audits is not None else None)
    app.include_router(audit_events_router(audit_access.audit_reader, audits))
    # API_SPEC §21.2: tenant_admin only; agents and approvers are refused (W9).
    webhook_access = HumanAccess(agent_auth if webhooks is not None else None)
    app.include_router(webhook_endpoints_router(webhook_access.tenant_admin, webhooks))
    # ADR-168: any seeded human; built from the principal authentication already resolved.
    app.include_router(
        humans_router(
            HumanAccess(agent_auth).current_human,
            None if agent_auth is None else agent_auth.record_rejection,
        )
    )
    check_route_classes(app.routes)
    return app
