"""Verify a presented agent credential (DATA_MODEL §5.3, §7, §8.2, §9.6).

One short transaction: read the credential joined to its agent by primary key, decide in
memory, and on success apply the throttled ``last_used_at`` write and the re-hash under the
current pepper. They lock only the credential row and never wait on the agent row (ADR-063).
When a re-hash is due, both writes are one conditional UPDATE, after a ``FOR UPDATE`` lock of
the credential row: as two UPDATEs, the second re-runs the foreign-key check against the agent
row and deadlocks with a rotation or revocation queued on the credential (QA-M1-04-3).

Rejections (DATA_MODEL §7.3). Built with ``AuthenticationRejections`` (the API), every call
must name the request (``origin``) and the rejection is recorded: a malformed value (R3) read
nothing, so its event gets its own transaction and cannot turn the ``401`` into an error;
every other rejection is written in this same transaction before it commits. Built without it
(callers that test the decision alone), a call must not name a request and the rejection is
returned unrecorded. Mixing the two raises ``ValueError`` before anything is read, so a
recording instance cannot skip its record through a forgotten argument (M1-05 QA
observation 7).

Fail closed (API_SPEC R11, FAILURE_MATRIX F-31, F-33): anything that stops verification from
completing once the credential parsed -- a database error, an active credential whose pepper is
not loaded, a record that cannot be written -- raises ``AuthenticationUnavailableError``
(``503``), logged at ERROR, never a success and never a ``401``. The database driver's
exceptions cannot be named here (ARCHITECTURE §4 rule 3), so every exception is treated so;
an unexpected bug is therefore a ``503``, not a ``500``, which is still a refusal.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.context import RequestOrigin
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.ports import AuthenticationUnavailableCause, Clock, CredentialKeyring
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.audit.records import SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import (
    CredentialCheck,
    MalformedCredentialError,
    PresentedCredential,
    check_stored_credential,
    credential_mac,
    last_used_write_due,
    parse_agent_credential,
    verify_unknown_credential,
)
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.rejections import REJECTION_FOR_CHECK, AuthFailureReason

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AgentAuthenticationRejected:
    reason: AuthFailureReason
    credential_id: uuid.UUID | None
    """The parsed ``agp_<credential_id>`` prefix; ``None`` when the value did not parse."""
    tenant_id: uuid.UUID | None
    """Set only when possession was proven, so the record goes to that tenant's audit."""
    agent_id: uuid.UUID | None


class AuthenticateAgent:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        keyring: CredentialKeyring,
        rejections: AuthenticationRejections | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._keyring = keyring
        self._rejections = rejections

    def __call__(
        self, presented: Secret, origin: RequestOrigin | None = None
    ) -> AgentPrincipal | AgentAuthenticationRejected:
        """Check the credential value that followed ``Bearer ``.

        Raises ``AuthenticationUnavailableError`` when verification cannot complete.
        """
        recorder = self._recorder(origin)
        try:
            credential = parse_agent_credential(presented)
        except MalformedCredentialError:
            if recorder is not None and origin is not None:
                recorder.record_without_read(SecurityEventReason.MALFORMED_CREDENTIAL, origin)
            return AgentAuthenticationRejected(
                AuthFailureReason.MALFORMED_CREDENTIAL, None, None, None
            )
        try:
            return self._verify(credential, origin, recorder)
        except AuthenticationUnavailableError:
            raise
        except Exception as error:
            logger.error(
                "authentication.unavailable",
                exc_info=True,
                extra={"credential_id": str(credential.credential_id)},
            )
            raise AuthenticationUnavailableError(
                principal_type=ActorType.AGENT, cause=AuthenticationUnavailableCause.ERROR
            ) from error

    def _recorder(self, origin: RequestOrigin | None) -> AuthenticationRejections | None:
        # The two modes never mix (M1-05 QA observation 7): an instance built to record must
        # be given the request, or a forgotten argument would skip the record silently.
        if origin is not None and self._rejections is None:
            raise ValueError("recording a rejection needs AuthenticationRejections")
        if origin is None and self._rejections is not None:
            raise ValueError("an authenticator that records rejections needs the request origin")
        return self._rejections

    def _verify(
        self,
        credential: PresentedCredential,
        origin: RequestOrigin | None,
        recorder: AuthenticationRejections | None,
    ) -> AgentPrincipal | AgentAuthenticationRejected:
        credential_id = credential.credential_id
        now = self._clock.now()
        current_key_id, current_key = self._keyring.current()

        def reject(
            uow: UnitOfWork, rejection: AgentAuthenticationRejected
        ) -> AgentAuthenticationRejected:
            if recorder is not None and origin is not None:
                recorder.add_to(
                    uow,
                    rejection.reason,
                    origin,
                    now,
                    credential_id=credential_id,
                    tenant_id=rejection.tenant_id,
                    agent_id=rejection.agent_id,
                )
            uow.commit()
            return rejection

        with self._uow_factory() as uow:
            stored = uow.credentials.find_for_authentication(credential_id)
            if stored is None:
                verify_unknown_credential(current_key, credential_id, credential.secret)
                return reject(
                    uow,
                    AgentAuthenticationRejected(
                        AuthFailureReason.UNKNOWN_CREDENTIAL, credential_id, None, None
                    ),
                )
            check = check_stored_credential(
                stored, self._keyring.get(stored.hash_key_id), credential.secret, now
            )
            if check is CredentialCheck.KEY_UNAVAILABLE:
                logger.error(
                    "credential.key_unavailable",
                    extra={"credential_id": str(credential_id), "hash_key_id": stored.hash_key_id},
                )
                raise AuthenticationUnavailableError(
                    principal_type=ActorType.AGENT,
                    cause=AuthenticationUnavailableCause.KEY_UNAVAILABLE,
                )
            if check is not CredentialCheck.ACCEPTED:
                reason = REJECTION_FOR_CHECK[check]
                if reason.possession_proven:
                    rejection = AgentAuthenticationRejected(
                        reason, credential_id, stored.tenant_id, stored.agent_id
                    )
                else:
                    rejection = AgentAuthenticationRejected(reason, credential_id, None, None)
                return reject(uow, rejection)
            if stored.hash_key_id != current_key_id:
                # Revoked since the read above: the conditional update would skip it anyway.
                if uow.credentials.lock_for_use(credential_id):
                    uow.credentials.rehash(
                        credential_id,
                        old_key_id=stored.hash_key_id,
                        new_hash=credential_mac(current_key, credential_id, credential.secret),
                        new_key_id=current_key_id,
                        used_at=now,
                    )
            elif last_used_write_due(stored.last_used_at, now):
                uow.credentials.record_use(credential_id, now)
            uow.commit()
        return AgentPrincipal(
            tenant_id=stored.tenant_id,
            agent_id=stored.agent_id,
            credential_id=stored.credential_id,
            scopes=stored.scopes,
            agent_name=stored.agent_name,
            agent_status=stored.agent_status,
            expires_at=stored.expires_at,
        )
