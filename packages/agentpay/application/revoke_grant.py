"""Revoke an unused grant (DATA_MODEL §19.9.3; API_SPEC §17.6; ADR-115, ADR-123, ADR-134).

The bound agent or a human ``tenant_admin``/``approver`` of the tenant may revoke. Revocation
only removes authority, so there is no identity re-check inside the transaction. One
transaction, locks in the global order (§19.17): request -> grant -> reservation -> bucket, with
``now`` read after the request and grant locks (ADR-123).

- Stored ``REVOKED``: nothing written, the current representation (naturally idempotent).
- ``CLAIMED``, ``CONSUMED`` or stored ``EXPIRED``: ``409 grant_not_revocable``, nothing written.
- ``ISSUED`` under ``AUTHORIZED``, before the request deadline (also past the grant's own shorter
  ``expires_at``): grant ``REVOKED``, request ``CANCELLED``, hold ``RELEASED`` once, audit
  ``grant.revoked`` (actor the caller), event ``purchase_request.cancelled`` (``grant_revoke``,
  DATA_MODEL §20.5).
- ``ISSUED`` under ``AUTHORIZED`` at or past the request deadline (late revoke, ADR-134): the
  request expiry with step G1 (``source: revoke_call``) is applied and committed, and the answer
  is ``409 grant_not_revocable`` with both statuses ``EXPIRED`` — the same outcome as when the
  expiry janitor locked first.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from dataclasses import dataclass
from typing import Final, Literal

from agentpay.application.context import AgentContext
from agentpay.application.errors import (
    BudgetBusyError,
    GrantNotFoundError,
    GrantNotRevocableError,
    InvariantViolationError,
    PurchaseRequestBusyError,
)
from agentpay.application.expire_purchase_request import ExpirySource, expire_purchase_request
from agentpay.application.issue_grant import GrantView
from agentpay.application.outbox import record_event
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.settle_reservation import release_reservation
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.domain.grant import GrantStatus
from agentpay.domain.principals import ActorType
from agentpay.domain.purchase import PurchaseStatus, is_past_deadline
from agentpay.domain.reservation import ReservationStatus, SettleOutcome
from agentpay.events import payloads
from agentpay.identity.principals import HumanPrincipal, Role

logger = logging.getLogger(__name__)

LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout = '2s'`` (DATA_MODEL §19.1)."""

_NOT_REVOCABLE: Final = frozenset({GrantStatus.CLAIMED, GrantStatus.CONSUMED, GrantStatus.EXPIRED})
_REVOKER_ROLES: Final = frozenset({Role.TENANT_ADMIN, Role.APPROVER})
# ``revoked_by`` of purchase_request.cancelled (DATA_MODEL §20.4).
_REVOKED_BY: Final[dict[ActorType, Literal["agent", "human"]]] = {
    ActorType.AGENT: "agent",
    ActorType.HUMAN: "human",
}


@dataclass(frozen=True, slots=True)
class RevokerContext:
    """Who revokes: the tenant, the audit actor, and for an agent its own ID (agents see only
    their own grants). Built with ``of_agent`` or ``of_human`` from the verified principal,
    never from the request body (ADR-014, ADR-056)."""

    tenant_id: uuid.UUID
    actor: Actor
    agent_id: uuid.UUID | None
    correlation_id: str

    @classmethod
    def of_agent(cls, context: AgentContext) -> RevokerContext:
        return cls(context.tenant_id, context.actor, context.agent_id, context.correlation_id)

    @classmethod
    def of_human(cls, principal: HumanPrincipal, correlation_id: str) -> RevokerContext:
        """``ValueError`` unless the principal has a row, a tenant and ``tenant_admin`` or
        ``approver`` there (ADR-115); the API refuses such a caller first and records it."""
        if (
            principal.human_principal_id is None
            or principal.tenant_id is None
            or not principal.roles & _REVOKER_ROLES
        ):
            raise ValueError("a human revoker needs tenant_admin or approver in a tenant")
        return cls(
            principal.tenant_id,
            Actor.human(principal.human_principal_id),
            None,
            correlation_id,
        )


class RevokeGrant:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def __call__(self, context: RevokerContext, grant_id: uuid.UUID) -> GrantView:
        """The Grant representation (``200``, no token). Raises ``GrantNotFoundError``,
        ``GrantNotRevocableError`` (after committing the expiry for a late revoke),
        ``PurchaseRequestBusyError`` or ``InvariantViolationError``."""
        if not isinstance(context, RevokerContext):
            raise TypeError("revoke takes a RevokerContext")
        if not isinstance(grant_id, uuid.UUID):
            raise TypeError("grant_id must be a UUID (the API answers a non-UUID path 404)")
        # Before BEGIN (§20.1): the ID of the cancellation's outbox row.
        event_id = self._ids.new_id()
        try:
            return self._transact(context, grant_id, event_id)
        except BudgetBusyError as busy:
            raise PurchaseRequestBusyError() from busy

    def _transact(
        self, context: RevokerContext, grant_id: uuid.UUID, event_id: uuid.UUID
    ) -> GrantView:
        tenant_id, agent_id = context.tenant_id, context.agent_id
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            uow.raise_on_lock_timeout(PurchaseRequestBusyError)
            # Step 1: the (immutable) request ID, unlocked, scoped to the caller.
            request_id = uow.authorization_grants.purchase_request_of(
                tenant_id, grant_id, agent_id=agent_id
            )
            if request_id is None:
                raise GrantNotFoundError()
            # Step 2.
            request = uow.purchase_requests.lock(tenant_id, request_id, skip_locked=False)
            grant = uow.authorization_grants.lock(tenant_id, grant_id, agent_id=agent_id)
            if request is None or grant is None:
                raise InvariantViolationError("a grant's request or the grant vanished")
            now = self._clock.now()
            # Step 3.
            if grant.status is GrantStatus.REVOKED:
                return GrantView.of(grant, now)  # nothing written, no audit
            if grant.status in _NOT_REVOCABLE:
                raise GrantNotRevocableError(grant.status, request.status)
            if request.status is not PurchaseStatus.AUTHORIZED or request.expires_at is None:
                raise InvariantViolationError("an ISSUED grant under a request not AUTHORIZED")
            if is_past_deadline(request.expires_at, now):
                # Step 3a (ADR-134): the expiry, as the janitor would apply it, committed.
                expire_purchase_request(
                    uow,
                    tenant_id,
                    request.id,
                    PurchaseStatus.AUTHORIZED,
                    now,
                    ExpirySource.REVOKE_CALL,
                    ids=self._ids,
                    correlation_id=context.correlation_id,
                )
                uow.commit()
                raise GrantNotRevocableError(GrantStatus.EXPIRED, PurchaseStatus.EXPIRED)
            # Step 4.
            reservation = uow.spending_reservations.lock(tenant_id, request.id)
            if reservation is None or reservation.status is not ReservationStatus.HELD:
                logger.error(
                    "grant.invariant_violated", extra={"purchase_request_id": str(request.id)}
                )
                raise InvariantViolationError("an AUTHORIZED request has no HELD reservation")
            # Step 5.
            if not uow.authorization_grants.revoke(tenant_id, grant.id, now=now):
                raise InvariantViolationError("the locked ISSUED grant was not revoked")
            if not uow.purchase_requests.transition(
                tenant_id,
                request.id,
                from_status=PurchaseStatus.AUTHORIZED,
                to_status=PurchaseStatus.CANCELLED,
                now=now,
                before_deadline=True,
            ):
                raise InvariantViolationError("the locked AUTHORIZED request did not move")
            settled = release_reservation(uow, tenant_id, request.id, now)
            if settled.outcome is not SettleOutcome.TRANSITIONED or settled.reservation is None:
                raise InvariantViolationError("the locked HELD reservation was not released")
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.GRANT_REVOKED,
                    resource_type=ResourceType.PURCHASE_REQUEST,
                    resource_id=request.id,
                    correlation_id=context.correlation_id,
                    metadata={
                        "grant_id": str(grant.id),
                        "reservation_id": str(reservation.id),
                        "reservation_status": settled.reservation.status.value,
                        "request_status": PurchaseStatus.CANCELLED.value,
                    },
                )
            )
            # §20.5 step 5: the principal kind only, never its identity.
            revoked_by = _REVOKED_BY.get(context.actor.actor_type)
            if revoked_by is None:
                raise InvariantViolationError("a revoker is an agent or a human")
            record_event(
                uow,
                payloads.purchase_request_cancelled(
                    tenant_id=tenant_id,
                    purchase_request_id=request.id,
                    agent_id=request.agent_id,
                    from_status=PurchaseStatus.AUTHORIZED,
                    source="grant_revoke",
                    revoked_by=revoked_by,
                    grant_id=grant.id,
                    reservation_id=reservation.id,
                ),
                event_id=event_id,
                now=now,
                correlation_id=context.correlation_id,
            )
            uow.commit()
        revoked = dataclasses.replace(
            grant, status=GrantStatus.REVOKED, updated_at=max(grant.updated_at, now), closed_at=now
        )
        return GrantView.of(revoked, now)
