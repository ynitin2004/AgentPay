"""Create and evaluate a purchase request (DATA_MODEL §16.8, API_SPEC §5.2, §6.14, §13).

The body is a proposal, possibly written by an LLM; the deterministic evaluator decides.
Everything the caller can influence is validated here before the transaction opens, so a
``422`` never takes a lock or consumes the idempotency key.

Decisions:

- Text rules for ``purpose`` and ``description`` (API_SPEC §1.4 "Strings", ADR-089): NFC first,
  then length in code points, no control characters, no whitespace or invisible character
  (``Zs``, ``Zl``, ``Zp``, ``Cf``) at either end, no ``agp_`` in any letter case, judged as
  ADR-090 judges names (default-ignorable code points removed, NFKC, case fold; coordinator
  decision for M2-08). The other name-only rules (bidi controls, Hangul fillers) are not
  applied: the spec scopes them to names. Surrogate code points are refused everywhere,
  because they cannot be stored as UTF-8 and would otherwise become a ``500``.
- One transaction in §16.8 order: lock timeout, agent ``FOR SHARE``, credential re-check
  (ADR-083), idempotency claim, policy read, evaluation, purchase, audit, stored response.
  The ``201`` body is rendered once by the API's renderer and the same bytes are stored and
  sent, so a replay is byte-identical.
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
from datetime import datetime, timedelta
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
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.purchase_views import PurchaseRequestView
from agentpay.application.repositories import (
    CredentialRow,
    IdempotencyRecordRow,
    PolicyVersionRow,
    PurchaseRequestRow,
)
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.domain.canonical import policy_content_hash, request_hash
from agentpay.domain.credential_marker import contains_credential_prefix
from agentpay.domain.money import MAX_WIRE_AMOUNT_MINOR, Money
from agentpay.domain.purchase import initial_status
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
_CREDENTIAL_MARKER: Final = "agp_"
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
    """The key if it is 1-128 of ``[A-Za-z0-9._:-]`` without ``agp_`` in any letter case
    (API_SPEC §5.2, ADR-084); else ``InvalidIdempotencyKeyError``."""
    if (
        type(value) is not str
        or _IDEMPOTENCY_KEY.fullmatch(value) is None
        or _CREDENTIAL_MARKER in value.lower()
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
    if any(unicodedata.category(char) == "Cc" for char in text):
        raise InvalidPurchaseRequestError(field, "Must not contain control characters.")
    if text and (_blank(text[0]) or _blank(text[-1])):
        raise InvalidPurchaseRequestError(
            field, "Must not start or end with whitespace or an invisible character."
        )
    if contains_credential_prefix(text):
        # ADR-089, ADR-090: a credential pasted into stored text, also when hidden by invisible
        # characters or look-alikes; the value is never echoed and the stored text is ``text``.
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
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._render = render

    def __call__(
        self, context: AgentContext, idempotency_key: str, draft: PurchaseDraft
    ) -> PurchaseCreation:
        """Raises ``InvalidIdempotencyKeyError`` and ``InvalidPurchaseRequestError`` before any
        read; then ``CredentialNoLongerValidError``, ``IdempotencyKeyConflictError`` or
        ``IdempotencyInProgressError``. Any other error rolls everything back (``500``)."""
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
        try:
            return self._create(context, record, purchase, now, audit_id)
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
            policy, snapshot = (None, None) if current is None else _policy_of(current)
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
            row = PurchaseRequestRow(
                id=record.resource_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                merchant_id=purchase.merchant_id,
                amount_minor=purchase.amount_minor,
                currency=purchase.currency,
                purpose=purchase.purpose,
                description=purchase.description,
                status=initial_status(evaluation.decision),
                decision=evaluation.decision,
                reason_codes=evaluation.reason_codes,
                policy_version_id=evaluation.policy_version_id,
                policy_snapshot=snapshot,
                request_hash=record.request_hash,
                created_at=now,
                updated_at=now,
            )
            uow.purchase_requests.add(row)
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
                    },
                )
            )
            body = self._render(_view(row, None if current is None else current.version))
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


def _policy_of(row: PolicyVersionRow) -> tuple[PolicyVersion, Mapping[str, object]]:
    """The version as the evaluator takes it, and its canonical document, stored as the
    purchase's snapshot (ADR-026). The snapshot must hash to the version's ``content_hash``,
    so the record always says exactly what was applied."""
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


def _view(row: PurchaseRequestRow, policy_version: int | None) -> PurchaseRequestView:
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
        created_at=row.created_at,
        updated_at=row.updated_at,
    )
