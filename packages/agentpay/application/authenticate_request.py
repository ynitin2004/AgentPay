"""Authenticate the caller of any endpoint from its ``Authorization`` headers (API_SPEC §3.5
R1-R11, DATA_MODEL §9.6, §9.7).

The header is classified first (``identity.access``): R1 and R2 are recorded as security
events in their own transaction and answered ``401`` whatever happens to that write. An
``agp_`` value goes to ``AuthenticateAgent`` (R3-R8, R11); any other bearer value goes to
``AuthenticateHuman`` (R9-R11). Both kinds are authenticated on every endpoint, because the
principal-type refusals (R12, R13) are recorded against the verified principal.

This is the outermost authentication use case, so each ``503 authentication_unavailable`` is
counted here, once, in ``agentpay_authentication_unavailable_total`` (ADR-070).
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from agentpay.application.authenticate_agent import (
    AgentAuthenticationRejected,
    AuthenticateAgent,
)
from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.context import RequestOrigin
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.ports import (
    AuthenticationUnavailableCause,
    AuthenticationUnavailableCounter,
)
from agentpay.audit.records import SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.access import HeaderRejection, HumanBearer, classify_authorization
from agentpay.identity.human_tokens import HumanTokenRejection
from agentpay.identity.principals import AgentPrincipal, HumanPrincipal

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AuthenticationFailed:
    """A ``401``. ``code`` is the API_SPEC §2.2 problem code; the reason stays in the record."""

    code: str


class AuthenticateAgentRequest:
    """Named for its first caller (M1-05); it authenticates agents and humans alike."""

    def __init__(
        self,
        authenticate_agent: AuthenticateAgent,
        rejections: AuthenticationRejections,
        unavailable: AuthenticationUnavailableCounter,
        *,
        human: AuthenticateHuman,
    ) -> None:
        self._authenticate_agent = authenticate_agent
        self._rejections = rejections
        self._unavailable = unavailable
        self._authenticate_human = human

    def __call__(
        self, authorization: Sequence[bytes], origin: RequestOrigin
    ) -> AgentPrincipal | HumanPrincipal | AuthenticationFailed:
        """``authorization`` is every ``Authorization`` header value, as received.

        Raises ``AuthenticationUnavailableError`` when verification cannot complete, after
        counting it once in ``agentpay_authentication_unavailable_total`` (ADR-070).
        """
        classified = classify_authorization(authorization)
        if isinstance(classified, HeaderRejection):
            self._rejections.record_without_read(SecurityEventReason(classified.value), origin)
            return AuthenticationFailed(classified.problem_code)
        if isinstance(classified, HumanBearer):
            return self._human(classified.value, origin)
        try:
            result = self._authenticate_agent(classified.value, origin)
        except AuthenticationUnavailableError as error:
            self._unavailable.increment(error.principal_type, error.cause)
            raise
        if isinstance(result, AgentAuthenticationRejected):
            return AuthenticationFailed(result.reason.problem_code)
        return result

    def _human(self, token: Secret, origin: RequestOrigin) -> HumanPrincipal | AuthenticationFailed:
        try:
            result = self._authenticate_human(token)
        except AuthenticationUnavailableError as error:
            # F-32: no key material. Configuration, known since startup, so a warning.
            logger.warning(
                "authentication.unavailable",
                extra={"principal_type": error.principal_type.value, "cause": error.cause.value},
            )
            self._unavailable.increment(error.principal_type, error.cause)
            raise
        except Exception as error:
            # A database error in practice (DATA_MODEL §9.7), or a bug; either way no principal.
            # Only the exception type is logged: a driver's message can carry the query
            # parameters, which here are the token's issuer and subject.
            logger.error(
                "authentication.unavailable",
                extra={
                    "principal_type": ActorType.HUMAN.value,
                    "cause": AuthenticationUnavailableCause.ERROR.value,
                    "error_type": type(error).__name__,
                },
            )
            unavailable = AuthenticationUnavailableError(
                principal_type=ActorType.HUMAN, cause=AuthenticationUnavailableCause.ERROR
            )
            self._unavailable.increment(unavailable.principal_type, unavailable.cause)
            raise unavailable from None
        if isinstance(result, HumanTokenRejection):
            # R9/R10: the token was not verified, so the row names no issuer or subject.
            self._rejections.record_without_read(SecurityEventReason(result.reason.value), origin)
            return AuthenticationFailed(result.reason.problem_code)
        return result
