"""Authenticate the caller of an agent endpoint from its ``Authorization`` headers
(API_SPEC §3.5 R1-R11, DATA_MODEL §9.6).

The header is classified first (``identity.access``): R1 and R2 are recorded as security
events in their own transaction and answered ``401`` whatever happens to that write; an
``agp_`` value goes to ``AuthenticateAgent`` (R3-R8, R11). Any other bearer value belongs to
the human verifier, which arrives with task M1-16; until then it cannot be verified and the
request fails closed with ``503 authentication_unavailable``, as DATA_MODEL §6 specifies for
an API without human key material.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from agentpay.application.authenticate_agent import (
    AgentAuthenticationRejected,
    AuthenticateAgent,
)
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.context import RequestOrigin
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.ports import (
    AuthenticationUnavailableCause,
    AuthenticationUnavailableCounter,
)
from agentpay.audit.records import SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.identity.access import HeaderRejection, HumanBearer, classify_authorization
from agentpay.identity.principals import AgentPrincipal


@dataclass(frozen=True, slots=True)
class AuthenticationFailed:
    """A ``401``. ``code`` is the API_SPEC §2.2 problem code; the reason stays in the record."""

    code: str


class AuthenticateAgentRequest:
    def __init__(
        self,
        authenticate_agent: AuthenticateAgent,
        rejections: AuthenticationRejections,
        unavailable: AuthenticationUnavailableCounter,
    ) -> None:
        self._authenticate_agent = authenticate_agent
        self._rejections = rejections
        self._unavailable = unavailable

    def __call__(
        self, authorization: Sequence[bytes], origin: RequestOrigin
    ) -> AgentPrincipal | AuthenticationFailed:
        """``authorization`` is every ``Authorization`` header value, as received.

        Raises ``AuthenticationUnavailableError`` when verification cannot complete, after
        counting it once in ``agentpay_authentication_unavailable_total`` (ADR-070).
        """
        classified = classify_authorization(authorization)
        if isinstance(classified, HeaderRejection):
            self._rejections.record_without_read(SecurityEventReason(classified.value), origin)
            return AuthenticationFailed(classified.problem_code)
        if isinstance(classified, HumanBearer):
            unavailable = AuthenticationUnavailableError(
                principal_type=ActorType.HUMAN,
                cause=AuthenticationUnavailableCause.VERIFIER_UNAVAILABLE,
            )
            self._unavailable.increment(unavailable.principal_type, unavailable.cause)
            raise unavailable
        try:
            result = self._authenticate_agent(classified.value, origin)
        except AuthenticationUnavailableError as error:
            self._unavailable.increment(error.principal_type, error.cause)
            raise
        if isinstance(result, AgentAuthenticationRejected):
            return AuthenticationFailed(result.reason.problem_code)
        return result
