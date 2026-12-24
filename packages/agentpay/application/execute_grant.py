"""Claim execution with a grant (DATA_MODEL §19.3 execution request hash, §19.6, §19.7, §19.9.2;
API_SPEC §17.4, §17.8; ADR-030, ADR-031, ADR-118, ADR-123, ADR-126).

The trusted adapter presents the grant token with the binding it expects; the backend decides.
The claim moves the grant ``ISSUED -> CLAIMED`` and the request ``AUTHORIZED -> EXECUTING`` and
inserts one ``PENDING`` execution with ``attempt_count = 0``: the durable command the worker
dispatches (ADR-051). **No simulator or network call happens here** (ADR-031).

One transaction, locks in the global order (§19.17): agent ``FOR SHARE`` -> agent-scope
idempotency claim -> request -> grant -> reservation -> bucket. Before ``BEGIN``: the key and the
body are validated, the execution request hash computed (never over the token, §17.8), and the
claim, execution, audit and event IDs generated. The claim (or a boundary refusal) writes one outbox
row beside its audit row (DATA_MODEL §20.5); a replay, conflict or rejection writes none.

Decisions:

- ``now`` for every grant, request and boundary comparison is read after the request and grant
  locks (ADR-123). The identity re-check is judged with that ``now`` on the claim path; on the
  paths that return before those locks (replay, conflict, unknown grant) it is judged with a
  clock read at that point, so a credential revoked since authentication is ``401`` on every
  path, before any answer about the key or the grant.
- The idempotency record's ``created_at``/``expires_at`` use one clock read before ``BEGIN``,
  as purchase creation does (§16.8); it also decides whether a stored record has expired.
- ``resource_id`` of the record is the purchase request the grant binds (§19.3), read unlocked
  before the claim (step 1). The replay's ``execution_id`` (its ``Location``) is read through
  ``execution_attempts_purchase_key``.
- ``403 invalid_grant`` and ``409 grant_binding_mismatch`` roll the claim back (key not
  consumed) and write ``grant.rejected`` in their own transaction, as conflicts are recorded;
  a failed record write is logged and the refusal stands.
- B1/B2/B4 at the boundary commit their effects with the claim deleted first (§19.9.2 step 9),
  so the ``409`` is not stored and the key stays free.
- A grant key ID this process has not loaded fails closed: ``500``, nothing changed, ERROR
  log ``grant.key_unavailable`` with the grant ID only (F-92).
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, NoReturn

from agentpay.application.boundary_reevaluation import (
    Boundary,
    lock_identity,
    record_auth_rejection,
    reevaluate_at_boundary,
    require_identity,
    revalidation_metadata,
)
from agentpay.application.context import AgentContext
from agentpay.application.create_purchase_request import check_idempotency_key
from agentpay.application.errors import (
    ApplicationError,
    BudgetBusyError,
    CredentialNoLongerValidError,
    GrantBindingMismatchError,
    GrantKeyUnavailableError,
    GrantNotFoundError,
    GrantNotUsableError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidExecutionRequestError,
    InvalidGrantError,
    InvariantViolationError,
    PurchaseRequestBusyError,
)
from agentpay.application.get_execution import ExecutionView
from agentpay.application.outbox import record_event
from agentpay.application.ports import Clock, GrantKeyring, IdGenerator
from agentpay.application.repositories import ExecutionRow, IdempotencyRecordRow
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.authorization.tokens import (
    MalformedGrantTokenError,
    parse_grant_token,
    verify_grant_hash,
)
from agentpay.domain.canonical import execution_request_hash
from agentpay.domain.execution import INITIAL_STATUS as INITIAL_EXECUTION_STATUS
from agentpay.domain.grant import effective_status, is_usable
from agentpay.domain.money import MAX_WIRE_AMOUNT_MINOR, PurchaseAmount
from agentpay.domain.purchase import PurchaseStatus
from agentpay.domain.reservation import ReservationStatus
from agentpay.domain.secret import Secret
from agentpay.events import payloads
from agentpay.policy.document import PolicyError, check_merchant_id

logger = logging.getLogger(__name__)

OPERATION: Final = "execution.create"
"""``idempotency_records.operation`` of this endpoint (ADR-126); its own scope (§17.8)."""
IDEMPOTENCY_RETENTION: Final = timedelta(hours=24)
"""ADR-024, as ``idempotency_records_retention`` checks."""
LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout = '2s'`` (DATA_MODEL §19.1; a contract value, not a setting)."""
ACCEPTED_STATUS: Final = 202

# grant.rejected reasons (DATA_MODEL §19.16): audit reason codes, not secrets.
TOKEN_MISMATCH: Final = "token_mismatch"  # noqa: S105  # nosec B105
BINDING_MISMATCH: Final = "binding_mismatch"

ExecutionResponseRenderer = Callable[[ExecutionView], bytes]
"""Serialises the ``202`` body (the API's transport schema). Called once per claim; its bytes
are stored for replay and sent."""


@dataclass(frozen=True, slots=True)
class ExecutionDraft:
    """The §17.4 body as received: types already strictly checked by the transport. The token
    stays wrapped in ``Secret`` until it is hashed."""

    grant_token: Secret
    merchant_id: str
    amount_minor: int
    currency: str

    def __repr__(self) -> str:
        return "ExecutionDraft(...)"


@dataclass(frozen=True, slots=True)
class ExecutionInput:
    """The validated, normalised body: the token's 43-character secret and the binding the
    caller asserts (hashed with the path grant ID; the secret never is)."""

    secret: Secret
    merchant_id: str
    amount_minor: int
    currency: str

    def __repr__(self) -> str:
        return f"ExecutionInput(merchant_id={self.merchant_id!r})"


@dataclass(frozen=True, slots=True)
class ExecutionClaim:
    """``202`` with ``Location: /v1/executions/{execution_id}``; ``replayed`` adds
    ``Idempotency-Replayed: true``."""

    execution_id: uuid.UUID
    body: bytes
    """The exact ``202`` body bytes: new, or stored by the first use of the key."""
    replayed: bool


def build_execution_input(draft: ExecutionDraft) -> ExecutionInput:
    """The validated body, or ``InvalidExecutionRequestError`` naming the member (``422``)."""
    try:
        secret = parse_grant_token(draft.grant_token)
    except MalformedGrantTokenError:
        raise InvalidExecutionRequestError(
            "grant_token", "Must be a grant token: grt_ followed by 43 base64url characters."
        ) from None
    try:
        merchant_id = check_merchant_id(draft.merchant_id)
    except PolicyError as error:
        raise InvalidExecutionRequestError("merchant_id", error.detail) from None
    amount = draft.amount_minor
    # type() and not isinstance(): bool is an int subclass (ADR-081).
    if type(amount) is not int or not 1 <= amount <= MAX_WIRE_AMOUNT_MINOR:
        raise InvalidExecutionRequestError(
            "amount_minor", f"Must be a JSON integer from 1 to {MAX_WIRE_AMOUNT_MINOR}."
        )
    currency = draft.currency
    if not (
        type(currency) is str and len(currency) == 3 and currency.isascii() and currency.isalpha()
    ):
        raise InvalidExecutionRequestError("currency", "Must be three ASCII letters.")
    return ExecutionInput(
        secret=secret, merchant_id=merchant_id, amount_minor=amount, currency=currency.upper()
    )


@dataclass(frozen=True, slots=True)
class _Call:
    """One validated call: everything fixed before ``BEGIN``."""

    context: AgentContext
    grant_id: uuid.UUID
    key: str
    body: ExecutionInput
    request_hash: bytes
    record_time: datetime
    claim_id: uuid.UUID
    execution_id: uuid.UUID
    event_id: uuid.UUID
    """The outbox row of whichever transition commits: the claim or a boundary refusal."""


class _GrantRejected(Exception):
    """Raised inside the transaction for ``invalid_grant``/``grant_binding_mismatch``, so the
    rollback happens before ``grant.rejected`` is written in its own transaction."""

    def __init__(
        self, error: ApplicationError, reason: str, request_id: uuid.UUID, fields: tuple[str, ...]
    ) -> None:
        super().__init__(reason)
        self.error = error
        self.reason = reason
        self.request_id = request_id
        self.fields = fields


class ExecuteGrant:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        keyring: GrantKeyring,
        render: ExecutionResponseRenderer,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._keyring = keyring
        self._render = render

    def __call__(
        self,
        context: AgentContext,
        grant_id: uuid.UUID,
        idempotency_key: str,
        draft: ExecutionDraft,
    ) -> ExecutionClaim:
        """Raises ``InvalidIdempotencyKeyError`` and ``InvalidExecutionRequestError`` before
        any read; then ``CredentialNoLongerValidError`` (recorded), ``GrantNotFoundError``,
        ``IdempotencyKeyConflictError`` (recorded), ``IdempotencyInProgressError``,
        ``InvalidGrantError`` or ``GrantBindingMismatchError`` (recorded), ``GrantNotUsableError``,
        ``PurchaseRequestRevalidationDeniedError`` or ``ApprovalRequiredError`` (both
        committed), ``PurchaseRequestBusyError``, ``GrantKeyUnavailableError`` or
        ``InvariantViolationError``. Anything else rolls everything back (``500``)."""
        if not isinstance(context, AgentContext):
            raise TypeError("execute takes an AgentContext")
        if not isinstance(grant_id, uuid.UUID):
            raise TypeError("grant_id must be a UUID (the API answers a non-UUID path 404)")
        key = check_idempotency_key(idempotency_key)
        body = build_execution_input(draft)
        call = _Call(
            context=context,
            grant_id=grant_id,
            key=key,
            body=body,
            request_hash=execution_request_hash(
                grant_id=grant_id,
                merchant_id=body.merchant_id,
                amount_minor=body.amount_minor,
                currency=body.currency,
            ),
            record_time=self._clock.now(),
            claim_id=self._ids.new_id(),
            execution_id=self._ids.new_id(),
            event_id=self._ids.new_id(),
        )
        try:
            return self._transact(call)
        except CredentialNoLongerValidError as refusal:
            record_auth_rejection(
                self._uow_factory,
                self._ids,
                context,
                refusal.reason,
                self._clock.now(),
                lambda: logger.exception("execution.rejection_not_recorded"),
            )
            raise
        except IdempotencyKeyConflictError as conflict:
            resource_id = conflict.resource_id
            self._record(lambda: self._conflict(call, resource_id))
            raise
        except _GrantRejected as rejected:
            grant_rejection = rejected
            self._record(lambda: self._rejected(call, grant_rejection))
            raise grant_rejection.error from None
        except BudgetBusyError as busy:
            raise PurchaseRequestBusyError() from busy

    def _transact(self, call: _Call) -> ExecutionClaim:
        context = call.context
        tenant_id, agent_id = context.tenant_id, context.agent_id
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            # A wait on the claim is idempotency_in_progress (the repository maps it); every
            # other wait is purchase_request_busy (§19.18).
            uow.raise_on_lock_timeout(PurchaseRequestBusyError)
            # Step 1: the grant's (immutable) request, unlocked, scoped to this agent.
            request_id = uow.authorization_grants.purchase_request_of(
                tenant_id, call.grant_id, agent_id=agent_id
            )
            identity = lock_identity(uow, context)  # step 2
            if request_id is None:
                require_identity(identity, self._clock.now())
                _refuse_unknown_grant(uow, call)
            # Step 3.
            replay = _claim(uow, call, request_id)
            if replay is not None:
                require_identity(identity, self._clock.now())
                # Read-only so far (a takeover delete is undone too): leave without commit.
                return replay
            # Step 4.
            request = uow.purchase_requests.lock(
                tenant_id, request_id, skip_locked=False, agent_id=agent_id
            )
            grant = uow.authorization_grants.lock(tenant_id, call.grant_id, agent_id=agent_id)
            if request is None or grant is None:
                raise InvariantViolationError("a grant's request or the grant vanished")
            now = self._clock.now()  # ADR-123
            agent = require_identity(identity, now)
            # Step 5: the token, in constant time, with the key that hashed this grant.
            key = self._keyring.get(grant.hash_key_id)
            if key is None:
                logger.error("grant.key_unavailable", extra={"grant_id": str(grant.id)})
                raise GrantKeyUnavailableError("the grant's hash key is not loaded")
            if not verify_grant_hash(key, grant.id, call.body.secret, grant.grant_hash):
                raise _GrantRejected(InvalidGrantError(), TOKEN_MISMATCH, request.id, ())
            # Step 6: the binding the caller asserts must be the grant's, member by member.
            fields = tuple(
                name
                for name, asserted, bound in (
                    ("merchant_id", call.body.merchant_id, grant.merchant_id),
                    ("amount_minor", call.body.amount_minor, grant.amount_minor),
                    ("currency", call.body.currency, grant.currency),
                )
                if asserted != bound
            )
            if fields:
                raise _GrantRejected(
                    GrantBindingMismatchError(fields), BINDING_MISMATCH, request.id, fields
                )
            # Step 7: usable (key not consumed on refusal).
            if not is_usable(grant.status, grant.expires_at, now):
                raise GrantNotUsableError(effective_status(grant.status, grant.expires_at, now))
            if request.status is not PurchaseStatus.AUTHORIZED:
                # A usable grant lives under an AUTHORIZED request only (GR-6, §19.12 G1).
                raise InvariantViolationError("a usable grant under a request not AUTHORIZED")
            # Step 8: never a claim without a hold.
            reservation = uow.spending_reservations.lock(tenant_id, request.id)
            if reservation is None or reservation.status is not ReservationStatus.HELD:
                logger.error(
                    "execution.invariant_violated", extra={"purchase_request_id": str(request.id)}
                )
                raise InvariantViolationError("an AUTHORIZED request has no HELD reservation")
            # Step 9.
            outcome = reevaluate_at_boundary(
                uow,
                boundary=Boundary.EXECUTE,
                context=context,
                agent=agent,
                request=request,
                reservation=reservation,
                grant=grant,
                now=now,
                ids=self._ids,
                event_id=call.event_id,
            )
            if outcome.refusal is not None:
                # The committed 409 is never stored: the claim goes first (key not consumed).
                if not uow.idempotency_records.delete_claim(tenant_id, call.claim_id):
                    raise InvariantViolationError("the uncommitted claim was not deleted")
                uow.commit()
                raise outcome.refusal
            if outcome.proceed is None:
                raise InvariantViolationError("a boundary result with neither outcome")
            # Step 10: the claim. No simulator or network call (ADR-031).
            if not uow.authorization_grants.claim(tenant_id, grant.id, now=now):
                raise InvariantViolationError("the locked usable grant was not claimed")
            if not uow.purchase_requests.transition(
                tenant_id,
                request.id,
                from_status=PurchaseStatus.AUTHORIZED,
                to_status=PurchaseStatus.EXECUTING,
                now=now,
            ):
                raise InvariantViolationError("the locked AUTHORIZED request did not move")
            execution = ExecutionRow(
                id=call.execution_id,
                tenant_id=tenant_id,
                agent_id=grant.agent_id,
                purchase_request_id=grant.purchase_request_id,
                grant_id=grant.id,
                # The binding comes from the locked grant, never from the caller (EX-2).
                merchant_id=grant.merchant_id,
                amount_minor=grant.amount_minor,
                currency=grant.currency,
                status=INITIAL_EXECUTION_STATUS,
                attempt_count=0,
                next_attempt_at=now,
                lease_expires_at=None,
                outcome_uncertain=False,
                last_error_code=None,
                failure_code=None,
                simulator_reference=None,
                result_recorded_at=None,
                created_at=now,
                updated_at=now,
                completed_at=None,
            )
            uow.execution_attempts.add(execution)
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.EXECUTION_REQUESTED,
                    resource_type=ResourceType.PURCHASE_REQUEST,
                    resource_id=request.id,
                    correlation_id=context.correlation_id,
                    metadata={
                        "execution_id": str(execution.id),
                        "grant_id": str(grant.id),
                        **revalidation_metadata(outcome.proceed),
                    },
                )
            )
            # §20.5: beside the audit row, before the stored response. Never the token.
            record_event(
                uow,
                payloads.execution_requested(
                    tenant_id=tenant_id,
                    purchase_request_id=execution.purchase_request_id,
                    agent_id=execution.agent_id,
                    execution_id=execution.id,
                    grant_id=execution.grant_id,
                    merchant_id=execution.merchant_id,
                    amount=PurchaseAmount(execution.amount_minor, execution.currency),
                ),
                event_id=call.event_id,
                now=now,
                correlation_id=context.correlation_id,
            )
            # Step 11.
            body = self._render(ExecutionView.of(execution))
            if not uow.idempotency_records.complete(
                tenant_id, call.claim_id, response_status=ACCEPTED_STATUS, response_body=body
            ):
                raise InvariantViolationError("the claimed idempotency record was not completed")
            uow.commit()
        return ExecutionClaim(execution_id=execution.id, body=body, replayed=False)

    def _record(self, build: Callable[[], AuditRecord]) -> None:
        try:
            record = build()
            with self._uow_factory() as uow:
                uow.audit_events.add(record)
                uow.commit()
        except Exception:
            # The refusal is already the safe outcome.
            logger.exception("execution.rejection_not_recorded")

    def _conflict(self, call: _Call, purchase_request_id: uuid.UUID) -> AuditRecord:
        return AuditRecord(
            id=self._ids.new_id(),
            tenant_id=call.context.tenant_id,
            created_at=self._clock.now(),
            actor=call.context.actor,
            action=AuditAction.EXECUTION_IDEMPOTENCY_CONFLICT,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=purchase_request_id,
            correlation_id=call.context.correlation_id,
            metadata={
                "operation": OPERATION,
                "idempotency_key_sha256": hashlib.sha256(call.key.encode("ascii")).hexdigest(),
            },
        )

    def _rejected(self, call: _Call, rejected: _GrantRejected) -> AuditRecord:
        metadata: dict[str, object] = {"grant_id": str(call.grant_id), "reason": rejected.reason}
        if rejected.reason == BINDING_MISMATCH:
            metadata["fields"] = list(rejected.fields)
        return AuditRecord(
            id=self._ids.new_id(),
            tenant_id=call.context.tenant_id,
            created_at=self._clock.now(),
            actor=call.context.actor,
            action=AuditAction.GRANT_REJECTED,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=rejected.request_id,
            correlation_id=call.context.correlation_id,
            metadata=metadata,
        )


def _live_record(uow: UnitOfWork, call: _Call) -> IdempotencyRecordRow | None:
    """The scope's committed record, ``None`` when absent or expired (expired is absent whether
    or not the janitor has run, API_SPEC §5.2)."""
    context = call.context
    existing = uow.idempotency_records.get(context.tenant_id, context.agent_id, OPERATION, call.key)
    if existing is not None and existing.expires_at <= call.record_time:
        return None
    return existing


def _refuse_unknown_grant(uow: UnitOfWork, call: _Call) -> NoReturn:
    """Step 3 for a grant this agent does not have: only a ``SELECT`` of the scope's record.
    A live record means the key was used for another grant (the path grant is in the hash):
    ``409 idempotency_key_conflict``; otherwise ``404`` (R17)."""
    existing = _live_record(uow, call)
    if existing is not None:
        raise IdempotencyKeyConflictError(existing.resource_id)
    raise GrantNotFoundError()


def _claim(uow: UnitOfWork, call: _Call, request_id: uuid.UUID) -> ExecutionClaim | None:
    """§19.9.2 step 3 with the §16.8 step 3a rules: ``None`` when this call owns the key, a
    replay otherwise."""
    context = call.context
    records = uow.idempotency_records
    record = IdempotencyRecordRow(
        id=call.claim_id,
        tenant_id=context.tenant_id,
        agent_id=context.agent_id,
        operation=OPERATION,
        idempotency_key=call.key,
        request_hash=call.request_hash,
        resource_id=request_id,
        response_status=None,
        response_body=None,
        created_at=call.record_time,
        expires_at=call.record_time + IDEMPOTENCY_RETENTION,
    )
    if records.claim(record):
        return None
    existing = records.get(context.tenant_id, context.agent_id, OPERATION, call.key)
    if existing is not None and existing.expires_at <= call.record_time:
        # Take over an expired key once (F-49).
        records.delete_expired(context.tenant_id, existing.id, call.record_time)
        if records.claim(record):
            return None
        existing = _live_record(uow, call)
    if existing is None:
        raise IdempotencyInProgressError()
    if existing.request_hash != call.request_hash:
        raise IdempotencyKeyConflictError(existing.resource_id)
    if existing.response_status != ACCEPTED_STATUS or existing.response_body is None:
        # A committed record without its response cannot be produced; fail closed.
        logger.critical(
            "idempotency.record_without_response", extra={"record_id": str(existing.id)}
        )
        raise InvariantViolationError("a committed idempotency record has no response")
    # The hash binds the path grant, so the stored record is about this grant's purchase.
    execution_id = uow.execution_attempts.id_for_request(context.tenant_id, existing.resource_id)
    if execution_id is None:
        raise InvariantViolationError("a stored execute response has no execution")
    return ExecutionClaim(execution_id=execution_id, body=existing.response_body, replayed=True)
