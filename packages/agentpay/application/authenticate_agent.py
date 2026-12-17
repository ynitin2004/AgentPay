"""Verify a presented agent credential (DATA_MODEL §5.3, §7, §8.2, §9.6).

One short transaction: read the credential joined to its agent by primary key, decide in
memory, and on success apply the throttled ``last_used_at`` write and the re-hash under the
current pepper. They lock only the credential row and never wait on the agent row (ADR-063).
When a re-hash is due, both writes are one conditional UPDATE, after a ``FOR UPDATE`` lock of
the credential row: as two UPDATEs, the second re-runs the foreign-key check against the agent
row and deadlocks with a rotation or revocation queued on the credential (QA-M1-04-3).

Seam for task M1-05: a rejection is returned, not recorded. DATA_MODEL §7.3 and §9.6 require
the rejection record in this same transaction -- a ``security_events`` row for
``malformed_credential``, ``unknown_credential``, ``secret_mismatch`` and
``secret_unverifiable`` (writer from M1-18: ``application.security_events``, which counts and
then inserts; the insert locks no identity row, ADR-063), and an ``auth.rejected`` audit row in
the credential's tenant when possession was proven (expired, rotated, agent revoked). Each rejection
carries what those rows need: the reason, the parsed credential ID, and the tenant and agent
only when ``reason.possession_proven``. Mapping database errors to
``503 authentication_unavailable`` is also M1-05's (the HTTP dependency).
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.ports import Clock, CredentialKeyring
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import (
    CredentialCheck,
    MalformedCredentialError,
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
        self, uow_factory: UnitOfWorkFactory, clock: Clock, keyring: CredentialKeyring
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._keyring = keyring

    def __call__(self, presented: Secret) -> AgentPrincipal | AgentAuthenticationRejected:
        """Check the credential value that followed ``Bearer ``.

        Raises ``AuthenticationUnavailableError`` when an active credential's pepper is not
        loaded in this process: an operator error that must be visible, never a 401.
        """
        try:
            credential = parse_agent_credential(presented)
        except MalformedCredentialError:
            return AgentAuthenticationRejected(
                AuthFailureReason.MALFORMED_CREDENTIAL, None, None, None
            )
        credential_id = credential.credential_id
        now = self._clock.now()
        current_key_id, current_key = self._keyring.current()
        with self._uow_factory() as uow:
            stored = uow.credentials.find_for_authentication(credential_id)
            if stored is None:
                verify_unknown_credential(current_key, credential_id, credential.secret)
                uow.commit()
                return AgentAuthenticationRejected(
                    AuthFailureReason.UNKNOWN_CREDENTIAL, credential_id, None, None
                )
            check = check_stored_credential(
                stored, self._keyring.get(stored.hash_key_id), credential.secret, now
            )
            if check is CredentialCheck.KEY_UNAVAILABLE:
                logger.error(
                    "credential.key_unavailable",
                    extra={"credential_id": str(credential_id), "hash_key_id": stored.hash_key_id},
                )
                raise AuthenticationUnavailableError()
            if check is not CredentialCheck.ACCEPTED:
                reason = REJECTION_FOR_CHECK[check]
                uow.commit()
                if reason.possession_proven:
                    return AgentAuthenticationRejected(
                        reason, credential_id, stored.tenant_id, stored.agent_id
                    )
                return AgentAuthenticationRejected(reason, credential_id, None, None)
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
