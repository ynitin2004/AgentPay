"""Rotate an agent's credential (DATA_MODEL §9.3, API_SPEC §6.6).

Lock order agent -> credential (ADR-063). Two rotations naming the same credential serialize
on the agent row; the second then sees a different current credential and gets
``CredentialRotationConflictError``. If the lock were bypassed, the partial unique index and
``agent_credentials_replaces_key`` reject the second insert with the same error.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from agentpay.application.context import AdminContext
from agentpay.application.credential_issuance import prepare_credential
from agentpay.application.errors import (
    AgentNotFoundError,
    AgentRevokedError,
    CredentialRotationConflictError,
    InvariantViolationError,
)
from agentpay.application.ports import Clock, CredentialKeyring, IdGenerator, SecretGenerator
from agentpay.application.repositories import CredentialRow
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import IssuedCredential, agent_view
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord, audit_timestamp
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import DEFAULT_LIFETIME_DAYS
from agentpay.identity.scopes import validate_scopes


class RotateCredential:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        secrets: SecretGenerator,
        keyring: CredentialKeyring,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._secrets = secrets
        self._keyring = keyring

    def __call__(
        self,
        context: AdminContext,
        agent_id: uuid.UUID,
        *,
        replaces_credential_id: uuid.UUID,
        scopes: Sequence[str] | None = None,
        credential_expires_in_days: int = DEFAULT_LIFETIME_DAYS,
    ) -> IssuedCredential:
        """Retire ``replaces_credential_id`` and issue a new credential, in one transaction.

        ``scopes`` omitted: the new credential keeps the old one's scopes. Raises
        ``AgentNotFoundError``, ``AgentRevokedError``, ``CredentialRotationConflictError``.
        """
        requested_scopes = None if scopes is None else validate_scopes(scopes)
        now = self._clock.now()
        prepared = prepare_credential(
            self._ids,
            self._secrets,
            self._keyring,
            now=now,
            lifetime_days=credential_expires_in_days,
        )
        tenant_id = context.tenant_id
        with self._uow_factory() as uow:
            agent = uow.agents.lock(tenant_id, agent_id)
            if agent is None:
                raise AgentNotFoundError()
            if agent.status is AgentStatus.REVOKED:
                raise AgentRevokedError()
            current = uow.credentials.lock_current(tenant_id, agent_id)
            if current is None:
                raise InvariantViolationError("a non-revoked agent has no current credential")
            if current.id != replaces_credential_id:
                raise CredentialRotationConflictError()
            # Revoke before insert: the partial unique index is not deferrable.
            if not uow.credentials.revoke_rotated(tenant_id, agent_id, current.id, now):
                raise InvariantViolationError("the locked current credential was not revoked")
            new_scopes = current.scopes if requested_scopes is None else requested_scopes
            credential = CredentialRow(
                id=prepared.credential_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                credential_hash=prepared.credential_hash,
                hash_key_id=prepared.hash_key_id,
                scopes=new_scopes,
                replaces_credential_id=current.id,
                created_at=now,
                expires_at=prepared.expires_at,
                revoked_at=None,
                revocation_reason=None,
                last_used_at=None,
            )
            uow.credentials.add(credential)
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.AGENT_CREDENTIAL_ROTATED,
                    resource_type=ResourceType.AGENT,
                    resource_id=agent_id,
                    correlation_id=context.correlation_id,
                    metadata={
                        "old_credential_id": str(current.id),
                        "new_credential_id": str(credential.id),
                        "scopes": [scope.value for scope in new_scopes],
                        "expires_at": audit_timestamp(credential.expires_at),
                    },
                )
            )
            uow.commit()
        return IssuedCredential(
            agent=agent_view(agent, credential, now),
            credential=prepared.presented,
            replaced_credential_id=current.id,
        )
