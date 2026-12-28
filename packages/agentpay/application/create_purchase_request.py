"""Create and evaluate a purchase request (DATA_MODEL §16.8, API_SPEC §5.2, §6.14, §13).

The body is a proposal, possibly written by an LLM; the deterministic evaluator decides.
Everything the caller can influence is validated here before the transaction opens, so a
``422`` never takes a lock or consumes the idempotency key.

Decisions:

- Text rules for ``purpose`` and ``description`` (API_SPEC §1.4 "Strings", ADR-089): NFC first,
  then length in code points, no control characters (``agentpay.domain.text``: ``Cc`` plus
  U+2028, U+2029, U+FFF9-U+FFFB, ADR-120), no whitespace or invisible character
  (``Zs``, ``Zl``, ``Zp``, ``Cf``) at either end, no ``agp_`` or ``grt_`` in any letter case
  (ADR-120), judged as ADR-090 judges names (default-ignorable code points removed, NFKC,
  case fold; coordinator decision for M2-08). The other name-only rules (bidi controls,
  Hangul fillers) are not applied: the spec scopes them to names. Surrogate code points are
  refused everywhere, because they cannot be stored as UTF-8 and would otherwise become a
  ``500``.
- One transaction in §16.8 order: lock timeout, agent ``FOR SHARE``, credential re-check
  (ADR-083), idempotency claim, policy read, evaluation, purchase, audit, stored response.
  The ``201`` body is rendered once by the API's renderer and the same bytes are stored and
  sent, so a replay is byte-identical.
- Budget step (DATA_MODEL §17.5, ADR-092 to ADR-095), only for a preliminary ``AUTHORIZE`` or
  ``REQUIRE_HUMAN_APPROVAL``: ensure and lock the ``(agent, currency, UTC day)`` bucket, check
  against the judged version's daily limit; fits -> the preliminary decision stands and a
  ``HELD`` reservation is made with the purchase; does not fit -> ``DENY`` with
  ``DAILY_LIMIT_EXCEEDED`` alone (a pending approval is never created without held budget).
  A replay returns before evaluation, so it never reserves.
- A second claim miss after an expired-record takeover re-reads the record: a live record
  committed by a concurrent retry answers replay or conflict (F-49); anything else is
  ``409 idempotency_in_progress`` (§16.8 step 3a).
- Rejections that must be recorded (``auth.rejected`` for the identity re-check,
  ``purchase_request.idempotency_conflict``) are written after the create transaction rolled
  back, in their own transaction. A failed record write is logged and the refusal stands.
"""

from __future__ import annotations

import hashlib
import logging
import re
import unicodedata
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Final

from agentpay.application.context import AgentContext
from agentpay.application.errors import (
    CredentialNoLongerValidError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidIdempotencyKeyError,
    InvalidPurchaseRequestError,
    InvariantViolationError,
)
from agentpay.application.outbox import record_event
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.purchase_views import PurchaseRequestView, ReservationView
from agentpay.application.repositories import (
    BudgetBucketRow,
    CredentialRow,
    IdempotencyRecordRow,
    PolicyVersionRow,
    PurchaseRequestRow,
    SpendingReservationRow,
)
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.domain.canonical import policy_content_hash, request_hash
from agentpay.domain.credential_marker import contains_plain_secret_prefix, contains_secret_prefix
from agentpay.domain.money import MAX_WIRE_AMOUNT_MINOR, Money, PurchaseAmount
from agentpay.domain.purchase import Decision, ReasonCode, initial_status
from agentpay.domain.reservation import INITIAL_STATUS as INITIAL_RESERVATION_STATUS
from agentpay.domain.text import ControlCharacterError, refuse_control_characters
from agentpay.events.payloads import (
    CreatedReservation,
    RequestedAmount,
    purchase_request_created,
)
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import RevocationReason
from agentpay.identity.rejections import AuthFailureReason
from agentpay.policy.document import (
    CurrencyLimit,
    PolicyDocument,
    PolicyError,
    PolicyVersion,
    canonical_form,
    check_merchant_id,
)
from agentpay.policy.evaluation import PurchaseProposal, evaluate_policy
from agentpay.spending import (
    RESERVATION_TTL_MAX_SECONDS,
    RESERVATION_TTL_MIN_SECONDS,
    budget_period_for,
    check_reservation,
    expiry_for,
)

logger = logging.getLogger(__name__)

OPERATION: Final = "purchase_request.create"
"""``idempotency_records.operation`` for this endpoint (ADR-023)."""
IDEMPOTENCY_RETENTION: Final = timedelta(hours=24)
"""ADR-024; hours, not a day, as ``idempotency_records_retention`` checks."""
LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""The 2 s wait on a concurrent claim (API_SPEC §5.2); a contract value (DATA_MODEL §16.13)."""
CREATED_STATUS: Final = 201

PURPOSE_MAX_LENGTH: Final = 200
DESCRIPTION_MAX_LENGTH: Final = 1000
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,128}", re.ASCII)
_EDGE_CATEGORIES: Final = frozenset({"Zs", "Zl", "Zp", "Cf"})

PurchaseResponseRenderer = Callable[[PurchaseRequestView], bytes]
"""Serialises the ``201`` body (the API's transport schema). Called once per creation; its
bytes are stored for replay and sent."""


@dataclass(frozen=True, slots=True)
class PurchaseDraft:
    """The §6.14 body as received: types already strictly checked by the transport."""

    merchant_id: str
    amount_minor: int
    currency: str
    purpose: str
    description: str | None = None

    def __repr__(self) -> str:
        return "PurchaseDraft(...)"


@dataclass(frozen=True, slots=True)
class PurchaseInput:
    """The validated, normalised values that are hashed and stored (DATA_MODEL §16.7 (1))."""

    merchant_id: str
    amount_minor: int
    currency: str
    purpose: str
    description: str | None

    def __repr__(self) -> str:
        return f"PurchaseInput(merchant_id={self.merchant_id!r})"


@dataclass(frozen=True, slots=True)
class PurchaseCreation:
    request_id: uuid.UUID
    body: bytes
    """The exact ``201`` body bytes: new, or stored by the first use of the key."""
    replayed: bool


def check_idempotency_key(value: str) -> str:
    """The key if it is 1-128 of ``[A-Za-z0-9._:-]`` without ``agp_``, ``grt_`` or ``whsec_`` in
    any letter case (API_SPEC §5.2, §21.9.1, ADR-084, ADR-120, ADR-180); else
    ``InvalidIdempotencyKeyError``."""
    if (
        type(value) is not str
        or _IDEMPOTENCY_KEY.fullmatch(value) is None
        or contains_plain_secret_prefix(value)
    ):
        raise InvalidIdempotencyKeyError()
    return value


def build_purchase_input(draft: PurchaseDraft) -> PurchaseInput:
    """The validated request, or ``InvalidPurchaseRequestError`` naming the field."""
    try:
        merchant_id = check_merchant_id(draft.merchant_id)
    except PolicyError as error:
        raise InvalidPurchaseRequestError("merchant_id", error.detail) from None
    amount = draft.amount_minor
    # type() and not isinstance(): bool is an int subclass (ADR-081, DM-7).
    if type(amount) is not int or not 1 <= amount <= MAX_WIRE_AMOUNT_MINOR:
        raise InvalidPurchaseRequestError(
            "amount_minor", f"Must be a JSON integer from 1 to {MAX_WIRE_AMOUNT_MINOR}."
        )
    currency = draft.currency
    if not (
        type(currency) is str and len(currency) == 3 and currency.isascii() and currency.isalpha()
    ):
        raise InvalidPurchaseRequestError("currency", "Must be three ASCII letters.")
    purpose = _text("purpose", draft.purpose, minimum=1, maximum=PURPOSE_MAX_LENGTH)
    description = (
        None
        if draft.description is None
        else _text("description", draft.description, minimum=0, maximum=DESCRIPTION_MAX_LENGTH)
    )
    return PurchaseInput(
        merchant_id=merchant_id,
        amount_minor=amount,
        currency=currency.upper(),
        purpose=purpose,
        description=description,
    )


def _text(field: str, value: str, *, minimum: int, maximum: int) -> str:
    if type(value) is not str:
        raise InvalidPurchaseRequestError(field, "Must be a string.")
    if any(unicodedata.category(char) == "Cs" for char in value):
        raise InvalidPurchaseRequestError(field, "Must not contain surrogate code points.")
    text = unicodedata.normalize("NFC", value)
    if not minimum <= len(text) <= maximum:
        raise InvalidPurchaseRequestError(field, f"Must be {minimum} to {maximum} characters long.")
    try:
        refuse_control_characters(text)
    except ControlCharacterError:
        raise InvalidPurchaseRequestError(field, "Must not contain control characters.") from None
    if text and (_blank(text[0]) or _blank(text[-1])):
        raise InvalidPurchaseRequestError(
            field, "Must not start or end with whitespace or an invisible character."
        )
    if contains_secret_prefix(text):
        # ADR-089, ADR-090, ADR-120: a credential or grant token pasted into stored text, also
        # when hidden by invisible characters or look-alikes; the value is never echoed and the
        # stored text is ``text``.
        raise InvalidPurchaseRequestError(field, "Must not contain a credential-shaped value.")
    return text


def _blank(char: str) -> bool:
    return char.isspace() or unicodedata.category(char) in _EDGE_CATEGORIES


class CreatePurchaseRequest:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        render: PurchaseResponseRenderer,
        *,
        reservation_ttl_seconds: int,
    ) -> None:
        """``reservation_ttl_seconds`` is ``RESERVATION_TTL_SECONDS`` (ADR-094); outside
        300-86400 raises ``ValueError`` here, at wiring time, not on a request."""
        if type(reservation_ttl_seconds) is not int or not (
            RESERVATION_TTL_MIN_SECONDS <= reservation_ttl_seconds <= RESERVATION_TTL_MAX_SECONDS
        ):
            raise ValueError(
                f"reservation_ttl_seconds must be an int from {RESERVATION_TTL_MIN_SECONDS}"
                f" to {RESERVATION_TTL_MAX_SECONDS}"
            )
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._render = render
        self._reservation_ttl_seconds = reservation_ttl_seconds

    def __call__(
        self, context: AgentContext, idempotency_key: str, draft: PurchaseDraft
    ) -> PurchaseCreation:
        """Raises ``InvalidIdempotencyKeyError`` and ``InvalidPurchaseRequestError`` before any
        read; then ``CredentialNoLongerValidError``, ``IdempotencyKeyConflictError``,
        ``IdempotencyInProgressError`` or ``BudgetBusyError``. Any other error rolls everything
        back (``500``)."""
        key = check_idempotency_key(idempotency_key)
        purchase = build_purchase_input(draft)
        digest = request_hash(
            merchant_id=purchase.merchant_id,
            amount_minor=purchase.amount_minor,
            currency=purchase.currency,
            purpose=purchase.purpose,
            description=purchase.description,
        )
        now = self._clock.now()
        request_id = self._ids.new_id()
        record = IdempotencyRecordRow(
            id=self._ids.new_id(),
            tenant_id=context.tenant_id,
            agent_id=context.agent_id,
            operation=OPERATION,
            idempotency_key=key,
            request_hash=digest,
            resource_id=request_id,
            response_status=None,
            response_body=None,
            created_at=now,
            expires_at=now + IDEMPOTENCY_RETENTION,
        )
        audit_id = self._ids.new_id()
        # DATA_MODEL §17.5 "before BEGIN": IDs, period and expiry; unused for a DENY.
        budget = _BudgetPlan(
            bucket_id=self._ids.new_id(),
            reservation_id=self._ids.new_id(),
            budget_period=budget_period_for(now),
            expires_at=expiry_for(now, self._reservation_ttl_seconds),
        )
        event_id = self._ids.new_id()
        try:
            return self._create(context, record, purchase, now, audit_id, budget, event_id)
        except CredentialNoLongerValidError as refusal:
            reason = refusal.reason
            self._record(lambda: self._auth_rejected(context, reason, now))
            raise
        except IdempotencyKeyConflictError as conflict:
            resource_id = conflict.resource_id
            self._record(lambda: self._conflict(context, key, resource_id, now))
            raise

    def _create(
        self,
        context: AgentContext,
        record: IdempotencyRecordRow,
        purchase: PurchaseInput,
        now: datetime,
        audit_id: uuid.UUID,
        budget: _BudgetPlan,
        event_id: uuid.UUID,
    ) -> PurchaseCreation:
        tenant_id, agent_id = context.tenant_id, context.agent_id
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            # Identity locks first (ADR-063, ADR-088): rotate, revoke and suspend wait for us.
            agent = uow.agents.lock_shared(tenant_id, agent_id)
            if agent is None or agent.status is AgentStatus.REVOKED:
                raise CredentialNoLongerValidError(AuthFailureReason.AGENT_REVOKED)
            credential = uow.credentials.get(tenant_id, agent_id, context.credential_id)
            if credential is None:
                raise InvariantViolationError("an authenticated credential has no row")
            rejection = _credential_rejection(credential, now)
            if rejection is not None:
                raise CredentialNoLongerValidError(rejection)
            replay = _claim(uow, record, now)
            if replay is not None:
                # Read-only so far (a takeover delete is undone too): leave without commit.
                return replay
            current = uow.policy_versions.current(tenant_id, agent_id)
            policy, snapshot = (None, None) if current is None else policy_of(current)
            evaluation = evaluate_policy(
                proposal=PurchaseProposal(
                    merchant_id=purchase.merchant_id,
                    amount_minor=purchase.amount_minor,
                    currency=purchase.currency,
                ),
                agent_suspended=agent.status is AgentStatus.SUSPENDED,
                policy=policy,
                now=now,
            )
            decision, reason_codes = evaluation.decision, evaluation.reason_codes
            admission: _Admission | None = None
            # ADR-093: a preliminary DENY touches no bucket and gets no reservation.
            if decision is not Decision.DENY:
                if policy is None:
                    raise InvariantViolationError("a non-DENY decision without a policy")
                admission = _admit(uow, context, purchase, policy, budget, now)
                if admission is None:
                    # Alone, and never PENDING_APPROVAL: a budget denial is not approvable.
                    decision, reason_codes = Decision.DENY, (ReasonCode.DAILY_LIMIT_EXCEEDED,)
            row = PurchaseRequestRow(
                id=record.resource_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                merchant_id=purchase.merchant_id,
                amount_minor=purchase.amount_minor,
                currency=purchase.currency,
                purpose=purchase.purpose,
                description=purchase.description,
                status=initial_status(decision),
                decision=decision,
                reason_codes=reason_codes,
                policy_version_id=evaluation.policy_version_id,
                policy_snapshot=snapshot,
                request_hash=record.request_hash,
                created_at=now,
                updated_at=now,
                # DATA_MODEL §18.6: the reservation's deadline is the request's; DENY has none.
                expires_at=None if decision is Decision.DENY else budget.expires_at,
            )
            uow.purchase_requests.add(row)
            reservation = None
            if admission is not None:
                # §17.5 step 6a, after the purchase row the reservation's FK points at.
                if not uow.budget_buckets.reserve(
                    tenant_id,
                    admission.bucket_id,
                    amount_minor=purchase.amount_minor,
                    limit_minor=admission.limit_minor,
                    now=now,
                ):
                    raise InvariantViolationError("the locked budget bucket was not updated")
                reservation = SpendingReservationRow(
                    id=budget.reservation_id,
                    tenant_id=tenant_id,
                    agent_id=agent_id,
                    purchase_request_id=row.id,
                    currency=row.currency,
                    budget_period=budget.budget_period,
                    amount_minor=row.amount_minor,
                    status=INITIAL_RESERVATION_STATUS,
                    expires_at=budget.expires_at,
                    created_at=now,
                    closed_at=None,
                )
                uow.spending_reservations.add(reservation)
            uow.audit_events.add(
                AuditRecord(
                    id=audit_id,
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.PURCHASE_REQUEST_CREATED,
                    resource_type=ResourceType.PURCHASE_REQUEST,
                    resource_id=row.id,
                    correlation_id=context.correlation_id,
                    metadata={
                        "decision": row.decision.value,
                        "reason_codes": [code.value for code in row.reason_codes],
                        "policy_version_id": (
                            None if row.policy_version_id is None else str(row.policy_version_id)
                        ),
                        "merchant_id": row.merchant_id,
                        "amount_minor": row.amount_minor,
                        "currency": row.currency,
                        # DATA_MODEL §17.11: both null when no reservation was made.
                        "reservation_id": None if reservation is None else str(reservation.id),
                        "budget_period": (
                            None if reservation is None else reservation.budget_period.isoformat()
                        ),
                    },
                )
            )
            record_event(
                uow,
                purchase_request_created(
                    tenant_id=tenant_id,
                    purchase_request_id=row.id,
                    agent_id=agent_id,
                    merchant_id=row.merchant_id,
                    amount=RequestedAmount(row.amount_minor, row.currency),
                    decision=row.decision,
                    reason_codes=row.reason_codes,
                    policy_version_id=row.policy_version_id,
                    status=row.status,
                    expires_at=row.expires_at,
                    reservation=(
                        None
                        if reservation is None
                        else CreatedReservation(
                            reservation_id=reservation.id,
                            budget_period=reservation.budget_period,
                        )
                    ),
                ),
                event_id=event_id,
                now=now,
                correlation_id=context.correlation_id,
            )
            body = self._render(
                _view(row, None if current is None else current.version, reservation)
            )
            if not uow.idempotency_records.complete(
                tenant_id, record.id, response_status=CREATED_STATUS, response_body=body
            ):
                raise InvariantViolationError("the claimed idempotency record was not completed")
            uow.commit()
        return PurchaseCreation(request_id=row.id, body=body, replayed=False)

    def _record(self, build: Callable[[], AuditRecord]) -> None:
        try:
            record = build()
            with self._uow_factory() as uow:
                uow.audit_events.add(record)
                uow.commit()
        except Exception:
            # The refusal is already the safe outcome.
            logger.exception("purchase_request.rejection_not_recorded")

    def _auth_rejected(
        self, context: AgentContext, reason: AuthFailureReason, now: datetime
    ) -> AuditRecord:
        return AuditRecord(
            id=self._ids.new_id(),
            tenant_id=context.tenant_id,
            created_at=now,
            actor=context.actor,
            action=AuditAction.AUTH_REJECTED,
            resource_type=ResourceType.AGENT_CREDENTIAL,
            resource_id=context.credential_id,
            correlation_id=context.correlation_id,
            metadata={"reason": reason.value},
        )

    def _conflict(
        self, context: AgentContext, key: str, resource_id: uuid.UUID, now: datetime
    ) -> AuditRecord:
        return AuditRecord(
            id=self._ids.new_id(),
            tenant_id=context.tenant_id,
            created_at=now,
            actor=context.actor,
            action=AuditAction.PURCHASE_REQUEST_IDEMPOTENCY_CONFLICT,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=resource_id,
            correlation_id=context.correlation_id,
            metadata={"idempotency_key_sha256": hashlib.sha256(key.encode("ascii")).hexdigest()},
        )


def _credential_rejection(credential: CredentialRow, now: datetime) -> AuthFailureReason | None:
    """R6-R8 as authentication decides them (revocation before expiry, DATA_MODEL §8.2)."""
    if credential.revoked_at is not None:
        if credential.revocation_reason is RevocationReason.ROTATED:
            return AuthFailureReason.CREDENTIAL_ROTATED
        return AuthFailureReason.AGENT_REVOKED
    if now >= credential.expires_at:
        return AuthFailureReason.CREDENTIAL_EXPIRED
    return None


def _claim(uow: UnitOfWork, record: IdempotencyRecordRow, now: datetime) -> PurchaseCreation | None:
    """§16.8 steps 3 and 3a: ``None`` when this request owns the key, a replay otherwise."""
    records = uow.idempotency_records
    if records.claim(record):
        return None
    existing = records.get(record.tenant_id, record.agent_id, OPERATION, record.idempotency_key)
    if existing is not None and existing.expires_at <= now:
        # Expired is absent whether or not the janitor has run (API_SPEC §5.2, F-49).
        records.delete_expired(record.tenant_id, existing.id, now)
        if records.claim(record):
            return None
        existing = records.get(record.tenant_id, record.agent_id, OPERATION, record.idempotency_key)
        if existing is not None and existing.expires_at <= now:
            existing = None
    if existing is None:
        raise IdempotencyInProgressError()
    if existing.request_hash != record.request_hash:
        raise IdempotencyKeyConflictError(existing.resource_id)
    if existing.response_status != CREATED_STATUS or existing.response_body is None:
        # §16.5: a committed record without its response cannot be produced; fail closed.
        logger.critical(
            "idempotency.record_without_response", extra={"record_id": str(existing.id)}
        )
        raise InvariantViolationError("a committed idempotency record has no response")
    return PurchaseCreation(
        request_id=existing.resource_id, body=existing.response_body, replayed=True
    )


def policy_of(row: PolicyVersionRow) -> tuple[PolicyVersion, Mapping[str, object]]:
    """The version as the evaluator takes it, and its canonical document, stored as the
    purchase's snapshot (ADR-026). The snapshot must hash to the version's ``content_hash``,
    so the record always says exactly what was applied. Also the approve re-evaluation's
    reader of the current version (DATA_MODEL §18.7)."""
    document = PolicyDocument.build(
        limits=tuple(
            CurrencyLimit(
                per_transaction_max=Money(limit.per_transaction_max_minor, limit.currency),
                approval_threshold=Money(limit.approval_threshold_minor, limit.currency),
                daily_limit=Money(limit.daily_limit_minor, limit.currency),
            )
            for limit in row.limits
        ),
        allowed_merchants=row.allowed_merchants,
        blocked_merchants=row.blocked_merchants,
        valid_until=row.valid_until,
    )
    snapshot = canonical_form(document)
    if policy_content_hash(snapshot) != row.content_hash:
        raise InvariantViolationError("a policy version does not match its content hash")
    return PolicyVersion(version_id=row.id, document=document), snapshot


@dataclass(frozen=True, slots=True)
class _BudgetPlan:
    """What DATA_MODEL §17.5 fixes before ``BEGIN``: IDs, the UTC day and the expiry."""

    bucket_id: uuid.UUID
    reservation_id: uuid.UUID
    budget_period: date
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class _Admission:
    """A reservation that fits: the locked bucket and the judged limit to record (ADR-092)."""

    bucket_id: uuid.UUID
    limit_minor: int


def _admit(
    uow: UnitOfWork,
    context: AgentContext,
    purchase: PurchaseInput,
    policy: PolicyVersion,
    budget: _BudgetPlan,
    now: datetime,
) -> _Admission | None:
    """DATA_MODEL §17.5 steps 5a-5c: ensure and lock the bucket, then the pure check against
    the judged version's limit. ``None`` means it does not fit. A lock wait past the timeout
    raises ``BudgetBusyError`` from the repository."""
    currency_limit = policy.document.limit_for(purchase.currency)
    if currency_limit is None:
        # Evaluation denies a currency without a limit (CURRENCY_NOT_ALLOWED) first.
        raise InvariantViolationError("an allowed currency has no limit")
    limit_minor = currency_limit.daily_limit.amount_minor
    buckets = uow.budget_buckets
    buckets.add_if_absent(
        BudgetBucketRow(
            id=budget.bucket_id,
            tenant_id=context.tenant_id,
            agent_id=context.agent_id,
            currency=purchase.currency,
            budget_period=budget.budget_period,
            limit_minor=limit_minor,
            reserved_minor=0,
            committed_minor=0,
            created_at=now,
            updated_at=now,
        )
    )
    bucket = buckets.lock(
        context.tenant_id, context.agent_id, purchase.currency, budget.budget_period
    )
    if bucket is None:
        raise InvariantViolationError("the budget bucket is missing after its insert")
    currency = purchase.currency
    check = check_reservation(
        reserved=Money(bucket.reserved_minor, currency),
        committed=Money(bucket.committed_minor, currency),
        amount=PurchaseAmount(purchase.amount_minor, currency),
        limit=Money(limit_minor, currency),
    )
    if not check.fits:
        return None
    return _Admission(bucket_id=bucket.id, limit_minor=limit_minor)


def _view(
    row: PurchaseRequestRow,
    policy_version: int | None,
    reservation: SpendingReservationRow | None,
) -> PurchaseRequestView:
    return PurchaseRequestView(
        request_id=row.id,
        tenant_id=row.tenant_id,
        agent_id=row.agent_id,
        merchant_id=row.merchant_id,
        amount_minor=row.amount_minor,
        currency=row.currency,
        purpose=row.purpose,
        description=row.description,
        status=row.status,
        decision=row.decision,
        reason_codes=row.reason_codes,
        policy_version_id=row.policy_version_id,
        policy_version=policy_version,
        reservation=(
            None
            if reservation is None
            else ReservationView(
                status=reservation.status,
                budget_period=reservation.budget_period,
                expires_at=reservation.expires_at,
            )
        ),
        created_at=row.created_at,
        updated_at=row.updated_at,
        expires_at=row.expires_at,
    )
