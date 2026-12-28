"""FastAPI dependencies that authenticate callers and check what they may call (API_SPEC §1.6
steps 3 to 5, §3.5; DATA_MODEL §9.6, §9.8): agent endpoints and their scopes, and the
human-only endpoints (``HumanAccess``), and reads open to both types (``ReaderAccess``).
Every one of them runs the rate limit (step 3a, ``apps.api.rate_limits``) right after
authentication succeeds.

Every ``Authorization`` header value the request carried is passed on as received, so a
second header (R2) cannot hide behind the first. The request columns of a rejection record are
taken from the ASGI scope only: the path re-encoded so it always fits the record
(QA-M1-18-5), the socket peer when it is an IP address (ADR-068), and the correlation ID the
middleware accepted (ADR-069). Identity and tenant come from the verified credential or token
and the server-side rows it names, never from the request (ADR-014, ADR-056).

Plain ``def`` dependencies: FastAPI runs them in its threadpool, where the synchronous Unit of
Work runs (ADR-066). This module has no ``from __future__ import annotations``: FastAPI reads
the ``Depends`` inside ``Annotated`` at definition time, and the scoped dependency refers to a
method of the instance that builds it.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request

from agentpay.application.authenticate_request import (
    AuthenticateAgentRequest,
    AuthenticationFailed,
)
from agentpay.application.context import (
    AdminContext,
    AgentContext,
    ApproverContext,
    PlatformAdminContext,
    RequestOrigin,
)
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.get_current_human import CurrentHumanContext
from agentpay.application.list_audit_events import AuditReaderContext
from agentpay.application.record_rejection import RecordRejection
from agentpay.audit.records import Actor, client_address_from_peer, normalise_request_path
from agentpay.domain.problem_details import ProblemCode, ProblemDetails
from agentpay.identity.access import missing_scopes
from agentpay.identity.human_access import HumanAuthority, check_human_authority
from agentpay.identity.principals import AgentPrincipal, HumanPrincipal
from agentpay.identity.scopes import Scope
from agentpay.observability.correlation import current_correlation_id, new_correlation_id
from apps.api.errors import ProblemError
from apps.api.rate_limits import RateLimiter

WWW_AUTHENTICATE = 'Bearer realm="agentpay"'
"""API_SPEC §2.1: no ``error_description``, so the header says nothing beyond ``code``."""

_UNAUTHORIZED_DETAILS: dict[ProblemCode, str] = {
    ProblemCode.UNAUTHENTICATED: "This endpoint requires an Authorization header.",
    ProblemCode.INVALID_CREDENTIAL: "The credential is not valid.",
    ProblemCode.CREDENTIAL_EXPIRED: "The credential has expired.",
    ProblemCode.CREDENTIAL_REVOKED: "The credential has been revoked.",
}
_UNAVAILABLE_DETAIL = "Authentication cannot be completed right now. Retry later."
_INSUFFICIENT_SCOPE_DETAIL = "The credential lacks a scope this endpoint requires."
AGENT_ONLY = ("agent",)
"""``allowed_principal_types`` of every agent endpoint (API_SPEC §2.2)."""
_AGENT_ONLY_DETAIL = "This endpoint is for agent principals only."


@dataclass(frozen=True, slots=True)
class AgentAuthServices:
    """The use cases the agent and human dependencies call; built by the composition root.

    ``rate_limit`` is §1.6 step 3a (ADR-145), run on every authenticated ``/v1`` call right
    after the principal is verified; ``None`` (an app built without one) skips it."""

    authenticate: AuthenticateAgentRequest
    record_rejection: RecordRejection
    rate_limit: RateLimiter | None = None


def request_origin(request: Request) -> RequestOrigin:
    scope = request.scope
    path = normalise_request_path(scope.get("path"))
    route = getattr(scope.get("route"), "path", None)
    client = scope.get("client")
    host = client[0] if isinstance(client, tuple | list) and client else None
    correlation_id = getattr(request.state, "correlation_id", None)
    if not isinstance(correlation_id, str):
        correlation_id = current_correlation_id() or new_correlation_id()
    return RequestOrigin(
        method=request.method,
        path=path,
        route=route if isinstance(route, str) else path,
        client_address=client_address_from_peer(host),
        correlation_id=correlation_id,
    )


def _authorization_values(request: Request) -> Sequence[bytes]:
    headers: list[tuple[bytes, bytes]] = request.scope.get("headers", [])
    return [value for name, value in headers if name.lower() == b"authorization"]


def _unavailable(origin: RequestOrigin) -> ProblemError:
    return ProblemError(
        ProblemDetails(
            code=ProblemCode.AUTHENTICATION_UNAVAILABLE,
            status=503,
            detail=_UNAVAILABLE_DETAIL,
            correlation_id=origin.correlation_id,
        )
    )


class AgentAuthentication:
    """Dependencies for endpoints only agents may call.

    ``services`` is ``None`` only in an application built without identity wiring (the
    readiness-only apps some tests build); every agent request then fails closed with
    ``503 authentication_unavailable``. The API process always supplies them
    (``apps.api.main.build_app``) and refuses to start when it cannot.
    """

    def __init__(self, services: AgentAuthServices | None) -> None:
        self._services = services

    def principal(self, request: Request) -> AgentPrincipal:
        """The authenticated agent, or a ``401`` / ``403`` / ``503`` problem (R1-R11, R13)."""
        origin = request_origin(request)
        services = _require(self._services, origin)
        result = _authenticate(services, request, origin)
        if isinstance(result, HumanPrincipal):
            services.record_rejection.principal_type_not_allowed(result, AGENT_ONLY, origin)
            raise _principal_type_not_allowed(AGENT_ONLY, _AGENT_ONLY_DETAIL, origin)
        return result

    def require_scopes(self, *scopes: Scope) -> Callable[..., AgentPrincipal]:
        """A dependency that authenticates the agent and then requires every scope in
        ``scopes`` (R16: ``403 insufficient_scope``, recorded as ``access.denied``)."""
        required = tuple(sorted(frozenset(scopes)))
        if not required:
            raise ValueError("require_scopes needs at least one scope")

        def scoped_agent(
            request: Request, principal: Annotated[AgentPrincipal, Depends(self.principal)]
        ) -> AgentPrincipal:
            if not missing_scopes(principal.scopes, required):
                return principal
            raise _insufficient_scope(self._services, principal, required, request_origin(request))

        return scoped_agent

    def context(self, *scopes: Scope) -> Callable[..., AgentContext]:
        """``require_scopes``, then the ``AgentContext`` the agent use cases take: tenant,
        agent and credential from the verified credential only (ADR-014)."""
        scoped = self.require_scopes(*scopes)

        def agent_context(
            request: Request, principal: Annotated[AgentPrincipal, Depends(scoped)]
        ) -> AgentContext:
            return AgentContext(
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                credential_id=principal.credential_id,
                correlation_id=request_origin(request).correlation_id,
            )

        return agent_context


HUMAN_ONLY = ("human",)
"""``allowed_principal_types`` of every human endpoint (API_SPEC §2.2)."""
_HUMAN_ONLY_DETAIL = "This endpoint is for human principals only."
_INSUFFICIENT_ROLE_DETAIL = "The caller lacks the role this endpoint requires."


class HumanAccess:
    """Dependencies for endpoints only humans may call: ``tenant_admin`` (the ``/v1/agents``
    administration endpoints), ``approver`` (the approval queue, approve and deny, M4) and
    ``platform_admin`` (``POST /v1/tenants``), API_SPEC §4.2.

    The ``Authorization`` header is classified and checked exactly as for agent endpoints, so
    R1-R11 answer the same way here. An agent credential that authenticates is then refused
    (R12: ``403 principal_type_not_allowed``, ``access.denied`` in the agent's tenant). A
    verified human without the endpoint's authority is refused with ``403 insufficient_role``
    (R14, R15), recorded in its tenant or, without one, as a security event.

    Each dependency yields the context its use case takes, built from the server-side state on
    the verified ``HumanPrincipal`` only (ADR-056, ADR-057).
    """

    def __init__(self, services: AgentAuthServices | None) -> None:
        self._services = services

    def tenant_admin(self, request: Request) -> AdminContext:
        """A human with ``tenant_admin`` in its tenant, or a ``401`` / ``403`` / ``503``."""
        origin = request_origin(request)
        human = self._human(request, origin, HumanAuthority.TENANT_ADMIN)
        # check_human_authority allowed it, so the human has a principal row and a tenant.
        if human.tenant_id is None or human.human_principal_id is None:
            raise RuntimeError("a tenant admin always has a tenant and a principal row")
        return AdminContext(
            tenant_id=human.tenant_id,
            actor=Actor.human(human.human_principal_id),
            correlation_id=origin.correlation_id,
        )

    def approver(self, request: Request) -> ApproverContext:
        """A human with ``approver`` in its tenant (API_SPEC §16.1-§16.4), or a ``401`` /
        ``403`` / ``503``. Any agent credential is R12 whatever its scopes; a human without
        the role (``tenant_admin`` only, a ``platform_admin`` with no membership, no
        membership) is R14 with ``required_role: approver`` (ADR-099)."""
        origin = request_origin(request)
        human = self._human(request, origin, HumanAuthority.APPROVER)
        # check_human_authority allowed it, so of() cannot refuse.
        return ApproverContext.of(human, origin.correlation_id)

    def platform_admin(self, request: Request) -> PlatformAdminContext:
        """A human with the ``platform_admin`` flag, or a ``401`` / ``403`` / ``503``.

        The flag gives no tenant; ``tenant_id`` is the human's own membership tenant, if any,
        and only names where a rejection of this caller's request is recorded."""
        origin = request_origin(request)
        human = self._human(request, origin, HumanAuthority.PLATFORM_ADMIN)
        if human.human_principal_id is None:
            raise RuntimeError("a platform admin always has a principal row")
        return PlatformAdminContext(
            actor=Actor.human(human.human_principal_id),
            correlation_id=origin.correlation_id,
            tenant_id=human.tenant_id,
            principal=human,
        )

    def audit_reader(self, request: Request) -> AuditReaderContext:
        """A human with ``tenant_admin`` or ``approver`` in its tenant (``GET
        /v1/audit-events``, API_SPEC §19.1), or a ``401`` / ``403`` / ``503``. Any agent is
        R12; a human with neither role is R14 with ``required_role: approver``, the least
        role that is enough. Which rows the roles show is the use case's (ADR-167)."""
        origin = request_origin(request)
        services = _require(self._services, origin)
        human = self._any_human(services, request, origin)
        if not any(
            check_human_authority(human, role).allowed
            for role in (HumanAuthority.TENANT_ADMIN, HumanAuthority.APPROVER)
        ):
            raise _insufficient_role(services, human, HumanAuthority.APPROVER, origin)
        return AuditReaderContext.of(human, origin.correlation_id)

    def current_human(self, request: Request) -> CurrentHumanContext:
        """Any verified human with a principal row, roles or not (``GET /v1/humans/me``,
        API_SPEC §19.10), or a ``401`` / ``403`` / ``503``. Any agent is R12. A token whose
        subject has no principal row is R14 with ``required_role: approver``, recorded as a
        tenantless security event, as on every limited route (ADR-156 (1), ADR-168)."""
        origin = request_origin(request)
        services = _require(self._services, origin)
        human = self._any_human(services, request, origin)
        if human.human_principal_id is None:
            raise _insufficient_role(services, human, HumanAuthority.APPROVER, origin)
        return CurrentHumanContext.of(human, origin.correlation_id)

    def _human(
        self, request: Request, origin: RequestOrigin, required: HumanAuthority
    ) -> HumanPrincipal:
        services = _require(self._services, origin)
        result = self._any_human(services, request, origin)
        decision = check_human_authority(result, required)
        if not decision.allowed:
            raise _insufficient_role(services, result, required, origin)
        return result

    @staticmethod
    def _any_human(
        services: AgentAuthServices, request: Request, origin: RequestOrigin
    ) -> HumanPrincipal:
        """R1-R11, then R12 for any agent."""
        result = _authenticate(services, request, origin)
        if isinstance(result, AgentPrincipal):
            services.record_rejection.principal_type_not_allowed(result, HUMAN_ONLY, origin)
            raise _principal_type_not_allowed(HUMAN_ONLY, _HUMAN_ONLY_DETAIL, origin)
        return result


class ReaderAccess:
    """Dependencies for read endpoints open to both principal types (API_SPEC §6.15, §6.16,
    ADR-083 (2)): an agent holding a scope, or a human holding one of several tenant roles.

    R1-R11 answer as everywhere. An agent without the scope is ``403 insufficient_scope``
    (R16); a human without any of the roles is ``403 insufficient_role`` (R14) with
    ``required_role`` naming ``reported``, the least role that is enough. Neither type is
    refused as the wrong type. Without ``services`` every request fails closed (``503``).
    """

    def __init__(self, services: AgentAuthServices | None) -> None:
        self._services = services

    def agent_or_human(
        self, scope: Scope, roles: tuple[HumanAuthority, ...], reported: HumanAuthority
    ) -> Callable[..., AgentContext | AdminContext]:
        if not roles or reported not in roles or HumanAuthority.PLATFORM_ADMIN in roles:
            raise ValueError("roles must be tenant roles and include the reported one")
        required_scope = (scope,)

        def reader(request: Request) -> AgentContext | AdminContext:
            origin = request_origin(request)
            services = _require(self._services, origin)
            result = _authenticate(services, request, origin)
            if isinstance(result, AgentPrincipal):
                if missing_scopes(result.scopes, required_scope):
                    raise _insufficient_scope(services, result, required_scope, origin)
                return AgentContext(
                    tenant_id=result.tenant_id,
                    agent_id=result.agent_id,
                    credential_id=result.credential_id,
                    correlation_id=origin.correlation_id,
                )
            if not any(check_human_authority(result, role).allowed for role in roles):
                raise _insufficient_role(services, result, reported, origin)
            # A tenant role was allowed, so the human has a tenant and a principal row.
            if result.tenant_id is None or result.human_principal_id is None:
                raise RuntimeError("a human with a tenant role always has a tenant and a row")
            return AdminContext(
                tenant_id=result.tenant_id,
                actor=Actor.human(result.human_principal_id),
                correlation_id=origin.correlation_id,
            )

        return reader


def _insufficient_scope(
    services: AgentAuthServices | None,
    principal: AgentPrincipal,
    required: tuple[Scope, ...],
    origin: RequestOrigin,
) -> ProblemError:
    """R16, recorded as ``access.denied``."""
    if services is not None:
        services.record_rejection.insufficient_scope(principal, required, origin)
    return ProblemError(
        ProblemDetails(
            code=ProblemCode.INSUFFICIENT_SCOPE,
            status=403,
            detail=_INSUFFICIENT_SCOPE_DETAIL,
            correlation_id=origin.correlation_id,
            extensions={"required_scopes": [scope.value for scope in required]},
        )
    )


def _insufficient_role(
    services: AgentAuthServices,
    principal: HumanPrincipal,
    required: HumanAuthority,
    origin: RequestOrigin,
) -> ProblemError:
    """R14/R15, recorded in the human's tenant or as a security event."""
    services.record_rejection.insufficient_role(principal, required, origin)
    return ProblemError(
        ProblemDetails(
            code=ProblemCode.INSUFFICIENT_ROLE,
            status=403,
            detail=_INSUFFICIENT_ROLE_DETAIL,
            correlation_id=origin.correlation_id,
            extensions={"required_role": required.value},
        )
    )


def _require(services: AgentAuthServices | None, origin: RequestOrigin) -> AgentAuthServices:
    if services is None:
        raise _unavailable(origin)
    return services


def _authenticate(
    services: AgentAuthServices, request: Request, origin: RequestOrigin
) -> AgentPrincipal | HumanPrincipal:
    """R1-R11 for any endpoint: a principal of either type, or a ``401`` / ``503``."""
    try:
        result = services.authenticate(_authorization_values(request), origin)
    except AuthenticationUnavailableError:
        raise _unavailable(origin) from None
    if isinstance(result, AuthenticationFailed):
        raise _unauthorized(result, origin)
    if services.rate_limit is not None:
        # Step 3a: before the type, role and scope checks, so forbidden calls count too, and
        # before the use case opens a transaction (no network call inside one).
        services.rate_limit.check(request.method, _route_template(request), result, origin)
    return result


def _route_template(request: Request) -> str:
    route = getattr(request.scope.get("route"), "path", None)
    if not isinstance(route, str):
        raise RuntimeError("an authenticated request always has a matched route")
    return route


def _principal_type_not_allowed(
    allowed: tuple[str, ...], detail: str, origin: RequestOrigin
) -> ProblemError:
    return ProblemError(
        ProblemDetails(
            code=ProblemCode.PRINCIPAL_TYPE_NOT_ALLOWED,
            status=403,
            detail=detail,
            correlation_id=origin.correlation_id,
            extensions={"allowed_principal_types": list(allowed)},
        )
    )


def _unauthorized(result: AuthenticationFailed, origin: RequestOrigin) -> ProblemError:
    code = ProblemCode(result.code)
    return ProblemError(
        ProblemDetails(
            code=code,
            status=401,
            detail=_UNAUTHORIZED_DETAILS[code],
            correlation_id=origin.correlation_id,
        ),
        headers={"WWW-Authenticate": WWW_AUTHENTICATE},
    )
