"""Register an agent with its first credential (DATA_MODEL §9.2, API_SPEC §6.4)."""

from __future__ import annotations

from collections.abc import Sequence

from agentpay.application.context import AdminContext
from agentpay.application.credential_issuance import prepare_credential
from agentpay.application.ports import Clock, CredentialKeyring, IdGenerator, SecretGenerator
from agentpay.application.repositories import AgentRow, CredentialRow
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import IssuedCredential, agent_view
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord, audit_timestamp
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import DEFAULT_LIFETIME_DAYS
from agentpay.identity.names import normalize_name
from agentpay.identity.scopes import validate_scopes


class RegisterAgent:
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
        *,
        name: str,
        scopes: Sequence[str],
        credential_expires_in_days: int = DEFAULT_LIFETIME_DAYS,
    ) -> IssuedCredential:
        """Insert agent, credential, and ``agent.created`` in one transaction.

        Raises ``InvalidNameError``, ``InvalidScopesError``, ``InvalidCredentialLifetimeError``
        before any database work, and ``AgentNameConflictError`` on a name clash.
        """
        agent_name = normalize_name(name)
        accepted_scopes = validate_scopes(scopes)
        now = self._clock.now()
        prepared = prepare_credential(
            self._ids,
            self._secrets,
            self._keyring,
            now=now,
            lifetime_days=credential_expires_in_days,
        )
        agent = AgentRow(
            id=self._ids.new_id(),
            tenant_id=context.tenant_id,
            name=agent_name,
            status=AgentStatus.ACTIVE,
            created_at=now,
            updated_at=now,
            revoked_at=None,
        )
        credential = CredentialRow(
            id=prepared.credential_id,
            tenant_id=context.tenant_id,
            agent_id=agent.id,
            credential_hash=prepared.credential_hash,
            hash_key_id=prepared.hash_key_id,
            scopes=accepted_scopes,
            replaces_credential_id=None,
            created_at=now,
            expires_at=prepared.expires_at,
            revoked_at=None,
            revocation_reason=None,
            last_used_at=None,
        )
        audit = AuditRecord(
            id=self._ids.new_id(),
            tenant_id=context.tenant_id,
            created_at=now,
            actor=context.actor,
            action=AuditAction.AGENT_CREATED,
            resource_type=ResourceType.AGENT,
            resource_id=agent.id,
            correlation_id=context.correlation_id,
            metadata={
                "name": agent_name,
                "credential_id": str(credential.id),
                "scopes": [scope.value for scope in accepted_scopes],
                "expires_at": audit_timestamp(credential.expires_at),
            },
        )
        with self._uow_factory() as uow:
            uow.agents.add(agent)
            uow.credentials.add(credential)
            uow.audit_events.add(audit)
            uow.commit()
        # Built only after the commit: the secret is never returned for work that rolled back.
        return IssuedCredential(
            agent=agent_view(agent, credential, now),
            credential=prepared.presented,
            replaced_credential_id=None,
        )
