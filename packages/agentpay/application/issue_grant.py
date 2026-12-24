"""Issue a grant, or re-issue it after a lost response (DATA_MODEL §19.6, §19.9.1; API_SPEC
§17.2, §17.3, §17.3.1; ADR-113, ADR-114, ADR-117, ADR-118, ADR-123; M5-00b).

The owning agent asks; the backend decides. A grant is issued only when every deterministic
precondition passes under the request lock: status ``APPROVED`` and ``now`` before the request
deadline (``now`` read *after* the lock, so neither a late approve nor a lock wait yields a grant
past it), a ``HELD`` hold, and the boundary re-evaluation (§19.7). Calling again on an
``AUTHORIZED`` request with a usable grant re-keys that grant (same ID, binding and expiry; the
old token stops matching at commit).

One transaction, locks in the global order (§19.17): agent ``FOR SHARE`` -> request -> [grant,
re-issue] -> reservation -> bucket. The raw token exists only in the returned ``Secret``: only
its keyed hash is stored, and nothing is kept for replay (issue takes no ``Idempotency-Key``).
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from agentpay.application.boundary_reevaluation import (
    Boundary,
    lock_identity,
    record_auth_rejection,
    reevaluate_at_boundary,
    require_identity,
    revalidation_metadata,
)
from agentpay.application.context import AgentContext
from agentpay.application.errors import (
    BudgetBusyError,
    CredentialNoLongerValidError,
    GrantNotUsableError,
    InvariantViolationError,
    PurchaseRequestBusyError,
    PurchaseRequestNotApprovedError,
    PurchaseRequestNotFoundError,
)
from agentpay.application.expire_purchase_request import ExpirySource, expire_purchase_request
from agentpay.application.outbox import record_event
from agentpay.application.ports import Clock, GrantKeyring, IdGenerator, SecretGenerator
from agentpay.application.repositories import GrantRow, LockedPurchaseRequest
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord, audit_timestamp
from agentpay.authorization.lifetime import grant_expires_at, validate_grant_ttl_seconds
from agentpay.authorization.tokens import format_grant_token, grant_hash
from agentpay.domain.grant import GrantStatus, effective_status, is_usable
from agentpay.domain.money import PurchaseAmount
from agentpay.domain.purchase import PurchaseStatus, is_past_deadline
from agentpay.domain.reservation import ReservationStatus
from agentpay.domain.secret import Secret
from agentpay.events import payloads

logger = logging.getLogger(__name__)

LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout = '2s'`` (DATA_MODEL §19.1; a contract value, not a setting)."""


@dataclass(frozen=True, slots=True)
class GrantView:
    """The Grant representation's content (API_SPEC §17.3), without the token. ``status`` is
    the effective status (stored ``ISSUED`` at or past ``expires_at`` reads ``EXPIRED``)."""

    grant_id: uuid.UUID
    request_id: uuid.UUID
    agent_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str
    status: GrantStatus
    expires_at: datetime
    created_at: datetime

    @classmethod
    def of(cls, row: GrantRow, now: datetime) -> GrantView:
        return cls(
            grant_id=row.id,
            request_id=row.purchase_request_id,
            agent_id=row.agent_id,
            merchant_id=row.merchant_id,
            amount_minor=row.amount_minor,
            currency=row.currency,
            status=effective_status(row.status, row.expires_at, now),
            expires_at=row.expires_at,
            created_at=row.created_at,
        )


@dataclass(frozen=True, slots=True)
class GrantIssue:
    """``201`` (issue) or ``200`` (``reissued``) with ``grant_token`` = ``token``, shown once."""

    view: GrantView
    token: Secret
    reissued: bool


class IssueGrant:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        secrets: SecretGenerator,
        keyring: GrantKeyring,
        *,
        grant_ttl_seconds: int,
    ) -> None:
        """``grant_ttl_seconds`` is ``GRANT_TTL_SECONDS`` (ADR-114); outside 30-3600 raises
        ``ValueError`` here, at wiring time."""
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._secrets = secrets
        self._keyring = keyring
        self._ttl_seconds = validate_grant_ttl_seconds(grant_ttl_seconds)

    def __call__(self, context: AgentContext, request_id: uuid.UUID) -> GrantIssue:
        """Raises ``CredentialNoLongerValidError`` (recorded), ``PurchaseRequestNotFoundError``,
        ``PurchaseRequestNotApprovedError`` (also after committing the expiry, M5-00b),
        ``GrantNotUsableError``, ``PurchaseRequestRevalidationDeniedError`` or
        ``ApprovalRequiredError`` (both committed), ``PurchaseRequestBusyError``, or
        ``InvariantViolationError``. Anything else rolls everything back (``500``)."""
        if not isinstance(context, AgentContext):
            raise TypeError("issue takes an AgentContext")
        if not isinstance(request_id, uuid.UUID):
            raise TypeError("request_id must be a UUID (the API answers a non-UUID path 404)")
        # Before BEGIN (§19.9.1, §20.1): the candidate grant ID, the event ID and the token.
        # No `now` yet.
        candidate_id = self._ids.new_id()
        event_id = self._ids.new_id()
        secret = self._secrets.new_secret()
        try:
            return self._transact(context, request_id, candidate_id, event_id, secret)
        except CredentialNoLongerValidError as refusal:
            record_auth_rejection(
                self._uow_factory,
                self._ids,
                context,
                refusal.reason,
                self._clock.now(),
                lambda: logger.exception("grant.rejection_not_recorded"),
            )
            raise
        except BudgetBusyError as busy:
            raise PurchaseRequestBusyError() from busy

    def _transact(
        self,
        context: AgentContext,
        request_id: uuid.UUID,
        candidate_id: uuid.UUID,
        event_id: uuid.UUID,
        secret: Secret,
    ) -> GrantIssue:
        tenant_id = context.tenant_id
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            uow.raise_on_lock_timeout(PurchaseRequestBusyError)
            identity = lock_identity(uow, context)  # step 1
            request = uow.purchase_requests.lock(  # step 2
                tenant_id, request_id, skip_locked=False, agent_id=context.agent_id
            )
            now = self._clock.now()  # step 3 (ADR-123)
            agent = require_identity(identity, now)
            if request is None:
                raise PurchaseRequestNotFoundError()
            # Step 4.
            grant: GrantRow | None = None
            if request.status is PurchaseStatus.AUTHORIZED:
                grant = uow.authorization_grants.lock_for_request(tenant_id, request.id)
                if grant is None:
                    raise InvariantViolationError("an AUTHORIZED request has no grant")
                if not is_usable(grant.status, grant.expires_at, now):
                    raise GrantNotUsableError(effective_status(grant.status, grant.expires_at, now))
            elif request.status is not PurchaseStatus.APPROVED:
                raise PurchaseRequestNotApprovedError(request.status)
            if request.expires_at is None:
                raise InvariantViolationError("an approved request has no deadline")
            if is_past_deadline(request.expires_at, now):
                if grant is not None:
                    # grant.expires_at <= request.expires_at (GR-6), and the grant was usable.
                    raise InvariantViolationError("a usable grant outlived its request")
                # Step 5 (M5-00b, F-78): the expiry, committed, and no grant.
                expire_purchase_request(
                    uow,
                    tenant_id,
                    request.id,
                    PurchaseStatus.APPROVED,
                    now,
                    ExpirySource.ISSUE_CALL,
                    ids=self._ids,
                    correlation_id=context.correlation_id,
                )
                uow.commit()
                raise PurchaseRequestNotApprovedError(PurchaseStatus.EXPIRED)
            # Step 6: never a grant without a hold.
            reservation = uow.spending_reservations.lock(tenant_id, request.id)
            if reservation is None or reservation.status is not ReservationStatus.HELD:
                logger.error(
                    "grant.invariant_violated", extra={"purchase_request_id": str(request.id)}
                )
                raise InvariantViolationError("an approved request has no HELD reservation")
            # Step 7.
            outcome = reevaluate_at_boundary(
                uow,
                boundary=Boundary.ISSUE,
                context=context,
                agent=agent,
                request=request,
                reservation=reservation,
                grant=grant,
                now=now,
                ids=self._ids,
                event_id=event_id,
            )
            if outcome.refusal is not None:
                uow.commit()
                raise outcome.refusal
            if outcome.proceed is None:
                raise InvariantViolationError("a boundary result with neither outcome")
            audit = {
                "reservation_id": str(reservation.id),
                **revalidation_metadata(outcome.proceed),
            }
            if grant is None:
                issued = self._issue(
                    uow, context, request, candidate_id, event_id, secret, now, audit
                )
                reissued = False
            else:
                # Re-issue changes no status, so it writes no event (§20.5).
                issued = self._reissue(uow, context, grant, secret, now, audit)
                reissued = True
            uow.commit()  # step 9
        return GrantIssue(
            view=GrantView.of(issued, now), token=format_grant_token(secret), reissued=reissued
        )

    def _issue(
        self,
        uow: UnitOfWork,
        context: AgentContext,
        request: LockedPurchaseRequest,
        grant_id: uuid.UUID,
        event_id: uuid.UUID,
        secret: Secret,
        now: datetime,
        audit: dict[str, object],
    ) -> GrantRow:
        """Step 8a."""
        if request.expires_at is None:
            raise InvariantViolationError("an approved request has no deadline")
        key_id, key = self._keyring.current()
        row = GrantRow(
            id=grant_id,
            tenant_id=request.tenant_id,
            agent_id=request.agent_id,
            purchase_request_id=request.id,
            # The binding comes from the locked request, never from the caller (GR-2).
            merchant_id=request.merchant_id,
            amount_minor=request.amount_minor,
            currency=request.currency,
            grant_hash=grant_hash(key, grant_id, secret),
            hash_key_id=key_id,
            status=GrantStatus.ISSUED,
            expires_at=grant_expires_at(
                now=now, ttl_seconds=self._ttl_seconds, request_expires_at=request.expires_at
            ),
            created_at=now,
            updated_at=now,
            claimed_at=None,
            closed_at=None,
        )
        uow.authorization_grants.add(row)
        if not uow.purchase_requests.transition(
            request.tenant_id,
            request.id,
            from_status=PurchaseStatus.APPROVED,
            to_status=PurchaseStatus.AUTHORIZED,
            now=now,
        ):
            raise InvariantViolationError("the locked APPROVED request did not move")
        self._audit(uow, context, AuditAction.GRANT_ISSUED, row, now, audit)
        # §20.5, beside the audit row. The builder has no member for the token, hash or key ID.
        record_event(
            uow,
            payloads.grant_issued(
                tenant_id=row.tenant_id,
                purchase_request_id=row.purchase_request_id,
                agent_id=row.agent_id,
                grant_id=row.id,
                expires_at=row.expires_at,
                merchant_id=row.merchant_id,
                amount=PurchaseAmount(row.amount_minor, row.currency),
            ),
            event_id=event_id,
            now=now,
            correlation_id=context.correlation_id,
        )
        return row

    def _reissue(
        self,
        uow: UnitOfWork,
        context: AgentContext,
        grant: GrantRow,
        secret: Secret,
        now: datetime,
        audit: dict[str, object],
    ) -> GrantRow:
        """Step 8b: a new hash over the existing grant ID; nothing else changes."""
        key_id, key = self._keyring.current()
        digest = grant_hash(key, grant.id, secret)
        if not uow.authorization_grants.rekey(
            grant.tenant_id, grant.id, grant_hash=digest, hash_key_id=key_id, now=now
        ):
            raise InvariantViolationError("the locked usable grant was not re-keyed")
        self._audit(uow, context, AuditAction.GRANT_REISSUED, grant, now, audit)
        return grant

    def _audit(
        self,
        uow: UnitOfWork,
        context: AgentContext,
        action: AuditAction,
        grant: GrantRow,
        now: datetime,
        extra: dict[str, object],
    ) -> None:
        """DATA_MODEL §19.16. Never the token, the hash or the key ID."""
        uow.audit_events.add(
            AuditRecord(
                id=self._ids.new_id(),
                tenant_id=grant.tenant_id,
                created_at=now,
                actor=context.actor,
                action=action,
                resource_type=ResourceType.PURCHASE_REQUEST,
                resource_id=grant.purchase_request_id,
                correlation_id=context.correlation_id,
                metadata={
                    "grant_id": str(grant.id),
                    "expires_at": audit_timestamp(grant.expires_at),
                    **extra,
                },
            )
        )
