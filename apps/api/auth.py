"""FastAPI dependencies that authenticate callers and check what they may call (API_SPEC §1.6
steps 3 to 5, §3.5; DATA_MODEL §9.6, §9.8): agent endpoints and their scopes, and the
human-only endpoints (``HumanAccess``).

Every ``Authorization`` header value the request carried is passed on as received, so a
second header (R2) cannot hide behind the first. The request columns of a rejection record are
taken from the ASGI scope only: the path re-encoded so it always fits the record
(QA-M1-18-5), the socket peer when it is an IP address (ADR-068), and the correlation ID the
middleware accepted (ADR-069). Identity and tenant come from the verified credential, never
from the request.

Plain ``def`` dependencies: FastAPI runs them in its threadpool, where the synchronous Unit of
Work runs (ADR-066). This module has no ``from __future__ import annotations``: FastAPI reads
the ``Depends`` inside ``Annotated`` at definition time, and the scoped dependency refers to a
method of the instance that builds it.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Annotated, NoReturn

from fastapi import Depends, Request

from agentpay.application.authenticate_request import (
    AuthenticateAgentRequest,
    AuthenticationFailed,
)
from agentpay.application.context import AdminContext, PlatformAdminContext, RequestOrigin
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.record_rejection import RecordRejection
from agentpay.audit.records import client_address_from_peer, normalise_request_path
from agentpay.domain.problem_details import ProblemCode, ProblemDetails
from agentpay.identity.access import missing_scopes
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.scopes import Scope
from agentpay.observability.correlation import current_correlation_id, new_correlation_id
from apps.api.errors import ProblemError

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


@dataclass(frozen=True, slots=True)
class AgentAuthServices:
    """The use cases the agent dependencies call; built by the composition root."""

    authenticate: AuthenticateAgentRequest
    record_rejection: RecordRejection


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
        """The authenticated agent, or a ``401`` / ``503`` problem (R1-R11)."""
        origin = request_origin(request)
        if self._services is None:
            raise _unavailable(origin)
        try:
            result = self._services.authenticate(_authorization_values(request), origin)
        except AuthenticationUnavailableError:
            raise _unavailable(origin) from None
        if isinstance(result, AuthenticationFailed):
            code = ProblemCode(result.code)
            raise ProblemError(
                ProblemDetails(
                    code=code,
                    status=401,
                    detail=_UNAUTHORIZED_DETAILS[code],
                    correlation_id=origin.correlation_id,
                ),
                headers={"WWW-Authenticate": WWW_AUTHENTICATE},
            )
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
            origin = request_origin(request)
            if self._services is not None:
                self._services.record_rejection.insufficient_scope(principal, required, origin)
            raise ProblemError(
                ProblemDetails(
                    code=ProblemCode.INSUFFICIENT_SCOPE,
                    status=403,
                    detail=_INSUFFICIENT_SCOPE_DETAIL,
                    correlation_id=origin.correlation_id,
                    extensions={"required_scopes": [scope.value for scope in required]},
                )
            )

        return scoped_agent


HUMAN_ONLY = ("human",)
"""``allowed_principal_types`` of every human endpoint (API_SPEC §2.2)."""
_HUMAN_ONLY_DETAIL = "This endpoint is for human principals only."


class HumanAccess:
    """Dependencies for endpoints only humans may call: ``tenant_admin`` (the ``/v1/agents``
    administration endpoints) and ``platform_admin`` (``POST /v1/tenants``), API_SPEC §4.2.

    The ``Authorization`` header is classified and checked exactly as for agent endpoints, so
    R1-R11 answer the same way here. An agent credential that authenticates is then refused
    (R12: ``403 principal_type_not_allowed``, ``access.denied`` in the agent's tenant). A human
    bearer value goes to the human verifier, which arrives with task M1-16; until then it
    cannot be verified and the request fails closed with ``503 authentication_unavailable``
    (DATA_MODEL §6, "Key missing"). M1-16 wires the verified human here: the role check (R14,
    R15), the principal-type check on agent endpoints (R13), and the context built from the
    server-side membership.

    Each dependency yields the context its use case takes, so tests that need an authorised
    human override it at this seam (``app.dependency_overrides``) and nowhere else.
    """

    def __init__(self, services: AgentAuthServices | None) -> None:
        self._services = services

    def tenant_admin(self, request: Request) -> AdminContext:
        """A human with ``tenant_admin`` in its tenant, or a ``401`` / ``403`` / ``503``."""
        self._refuse_until_humans_verify(request)

    def platform_admin(self, request: Request) -> PlatformAdminContext:
        """A human with the ``platform_admin`` flag, or a ``401`` / ``403`` / ``503``."""
        self._refuse_until_humans_verify(request)

    def _refuse_until_humans_verify(self, request: Request) -> NoReturn:
        origin = request_origin(request)
        if self._services is None:
            raise _unavailable(origin)
        try:
            result = self._services.authenticate(_authorization_values(request), origin)
        except AuthenticationUnavailableError:
            raise _unavailable(origin) from None
        if isinstance(result, AuthenticationFailed):
            raise _unauthorized(result, origin)
        self._services.record_rejection.principal_type_not_allowed(result, HUMAN_ONLY, origin)
        raise ProblemError(
            ProblemDetails(
                code=ProblemCode.PRINCIPAL_TYPE_NOT_ALLOWED,
                status=403,
                detail=_HUMAN_ONLY_DETAIL,
                correlation_id=origin.correlation_id,
                extensions={"allowed_principal_types": list(HUMAN_ONLY)},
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
