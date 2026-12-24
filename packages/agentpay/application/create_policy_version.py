"""Create a new policy version for an agent (DATA_MODEL §16.9, API_SPEC §6.11, ADR-082).

Decisions:

- The document is validated, made canonical and hashed before the transaction opens, so a
  ``422`` never takes a lock. ``valid_until`` must be later than ``now`` (API_SPEC §13.1); that
  needs the clock, so it is checked here and not by ``PolicyDocument`` (M2-05 note).
- Retry safety (ADR-082 (3)): a document whose content hash equals the current version's
  answers that version with ``created=False``; nothing is written, whatever ``base_version``
  says. Only then is ``base_version`` compared with the current version.
- Lock order (ADR-088): the agent ``FOR SHARE``, then the agent's ``spending_policies`` row.
  Two edits with the same ``base_version`` are serialised by the policy row lock, so the
  second sees the first's version and answers ``200`` (identical) or ``409``.
- The version and its limits are inserted together, so every version has at least one limit
  (DM-9): ``PolicyDocument`` refuses an empty ``limits``.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from agentpay.application.context import AdminContext
from agentpay.application.errors import (
    AgentNotFoundError,
    AgentRevokedError,
    InvalidPolicyError,
    InvariantViolationError,
    PolicyVersionConflictError,
)
from agentpay.application.outbox import record_event
from agentpay.application.policy_views import PolicyVersionView, policy_version_view
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.repositories import (
    PolicyLimitRow,
    PolicyVersionRow,
    SpendingPolicyRow,
)
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.domain.canonical import policy_content_hash
from agentpay.domain.money import MAX_WIRE_AMOUNT_MINOR, Money, MoneyError, parse_currency
from agentpay.events.payloads import policy_version_created
from agentpay.identity.agents import AgentStatus
from agentpay.policy.document import (
    MAX_MERCHANTS_PER_LIST,
    CurrencyLimit,
    PolicyDocument,
    PolicyError,
    PolicyErrorCode,
    canonical_form,
    check_merchant_id,
)


@dataclass(frozen=True, slots=True)
class PolicyLimitInput:
    """One ``limits[]`` entry as received: integers already strictly typed by the transport."""

    currency: str
    per_transaction_max_minor: int
    approval_threshold_minor: int
    daily_limit_minor: int


@dataclass(frozen=True, slots=True)
class PolicyDraft:
    """The §13.1 document as received, before the rules run."""

    limits: tuple[PolicyLimitInput, ...]
    allowed_merchants: tuple[str, ...]
    blocked_merchants: tuple[str, ...] = ()
    valid_until: datetime | None = None


@dataclass(frozen=True, slots=True)
class PolicyVersionResult:
    view: PolicyVersionView
    created: bool
    """``False`` when the document equals the current version's and nothing was written."""


def build_policy_document(draft: PolicyDraft, now: datetime) -> PolicyDocument:
    """The validated document, or ``InvalidPolicyError`` naming the field (API_SPEC §13.1)."""
    limits = tuple(_currency_limit(index, item) for index, item in enumerate(draft.limits))
    _check_merchant_list("allowed_merchants", draft.allowed_merchants)
    _check_merchant_list("blocked_merchants", draft.blocked_merchants)
    try:
        document = PolicyDocument.build(
            limits=limits,
            allowed_merchants=draft.allowed_merchants,
            blocked_merchants=draft.blocked_merchants,
            valid_until=draft.valid_until,
        )
    except PolicyError as error:
        raise InvalidPolicyError(_FIELD_OF_CODE.get(error.code, "limits"), error.detail) from None
    if document.valid_until is not None and document.valid_until <= now:
        raise InvalidPolicyError("valid_until", "valid_until must be later than now")
    return document


_FIELD_OF_CODE = {
    PolicyErrorCode.NO_LIMITS: "limits",
    PolicyErrorCode.DUPLICATE_CURRENCY: "limits",
    PolicyErrorCode.NO_ALLOWED_MERCHANTS: "allowed_merchants",
    PolicyErrorCode.MERCHANT_BOTH_ALLOWED_AND_BLOCKED: "blocked_merchants",
    PolicyErrorCode.INVALID_TIMESTAMP: "valid_until",
}


def _currency_limit(index: int, item: PolicyLimitInput) -> CurrencyLimit:
    field = f"limits.{index}"
    try:
        currency = parse_currency(item.currency)
    except MoneyError:
        raise InvalidPolicyError(
            f"{field}.currency", "currency must be a supported ISO 4217 code (INR or USD)"
        ) from None
    amounts = (
        ("per_transaction_max_minor", item.per_transaction_max_minor),
        ("approval_threshold_minor", item.approval_threshold_minor),
        ("daily_limit_minor", item.daily_limit_minor),
    )
    values: list[Money] = []
    for name, amount in amounts:
        # type() and not isinstance(): bool is an int subclass (ADR-081).
        if type(amount) is not int or not 0 <= amount <= MAX_WIRE_AMOUNT_MINOR:
            raise InvalidPolicyError(
                f"{field}.{name}", f"must be an integer from 0 to {MAX_WIRE_AMOUNT_MINOR}"
            )
        values.append(Money(amount, currency))
    try:
        return CurrencyLimit(
            per_transaction_max=values[0], approval_threshold=values[1], daily_limit=values[2]
        )
    except PolicyError as error:
        raise InvalidPolicyError(field, error.detail) from None


def _check_merchant_list(field: str, values: Sequence[str]) -> None:
    # Located per list; uniqueness across lists and emptiness are PolicyDocument's.
    if len(values) > MAX_MERCHANTS_PER_LIST:
        raise InvalidPolicyError(field, f"at most {MAX_MERCHANTS_PER_LIST} merchants per list")
    for index, value in enumerate(values):
        try:
            check_merchant_id(value)
        except PolicyError as error:
            raise InvalidPolicyError(f"{field}.{index}", error.detail) from None
    if len(set(values)) != len(values):
        raise InvalidPolicyError(field, "merchant IDs must be unique")


class CreatePolicyVersion:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def check(self, draft: PolicyDraft) -> None:
        """Run the document rules alone, so the router can answer ``422`` before the ``404``
        of a malformed agent ID (API_SPEC §1.6 steps 6 and 7). ``__call__`` runs them again."""
        build_policy_document(draft, self._clock.now())

    def __call__(
        self,
        context: AdminContext,
        agent_id: uuid.UUID,
        draft: PolicyDraft,
        *,
        base_version: int | None,
    ) -> PolicyVersionResult:
        """Raises ``InvalidPolicyError`` before any read; then ``AgentNotFoundError``,
        ``AgentRevokedError``, ``PolicyVersionConflictError``."""
        if base_version is not None and type(base_version) is not int:
            raise TypeError("base_version must be an int or None")
        created_by = context.actor.actor_id
        if created_by is None:
            raise InvariantViolationError("a tenant admin is a human principal with an ID")
        now = self._clock.now()
        document = build_policy_document(draft, now)
        content_hash = policy_content_hash(canonical_form(document))
        tenant_id = context.tenant_id
        new_policy_id = self._ids.new_id()
        version_id = self._ids.new_id()
        audit_id = self._ids.new_id()
        event_id = self._ids.new_id()
        with self._uow_factory() as uow:
            agent = uow.agents.lock_shared(tenant_id, agent_id)
            if agent is None:
                raise AgentNotFoundError()
            if agent.status is AgentStatus.REVOKED:
                raise AgentRevokedError()
            first = uow.spending_policies.add_if_absent(
                SpendingPolicyRow(
                    id=new_policy_id,
                    tenant_id=tenant_id,
                    agent_id=agent_id,
                    current_version=1,
                    created_at=now,
                    updated_at=now,
                )
            )
            if first:
                if base_version is not None:
                    raise PolicyVersionConflictError(None)
                policy_id, current_version = new_policy_id, 0
            else:
                policy = uow.spending_policies.lock(tenant_id, agent_id)
                if policy is None:
                    raise InvariantViolationError("an existing policy row was not found")
                current = uow.policy_versions.current(tenant_id, agent_id)
                if current is None or current.version != policy.current_version:
                    raise InvariantViolationError("the current policy version is missing")
                if current.content_hash == content_hash:
                    # Leaving without commit rolls back the empty transaction (ADR-082 (3)).
                    return PolicyVersionResult(policy_version_view(current, now), created=False)
                if base_version != policy.current_version:
                    raise PolicyVersionConflictError(policy.current_version)
                policy_id, current_version = policy.id, policy.current_version
            row = _version_row(
                document,
                version_id=version_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                policy_id=policy_id,
                version=current_version + 1,
                content_hash=content_hash,
                created_by=created_by,
                now=now,
            )
            uow.policy_versions.add(row)
            if current_version > 0 and not uow.spending_policies.advance(
                tenant_id, policy_id, expected_version=current_version, now=now
            ):
                raise InvariantViolationError("the locked policy was not advanced")
            uow.audit_events.add(
                AuditRecord(
                    id=audit_id,
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.POLICY_VERSION_CREATED,
                    resource_type=ResourceType.POLICY_VERSION,
                    resource_id=version_id,
                    correlation_id=context.correlation_id,
                    metadata={
                        "agent_id": str(agent_id),
                        "policy_id": str(policy_id),
                        "version": row.version,
                        "content_hash": content_hash.hex(),
                    },
                )
            )
            record_event(
                uow,
                policy_version_created(
                    tenant_id=tenant_id,
                    agent_id=agent_id,
                    policy_id=policy_id,
                    policy_version_id=version_id,
                    version=row.version,
                    effective_at=row.effective_at,
                ),
                event_id=event_id,
                now=now,
                correlation_id=context.correlation_id,
            )
            uow.commit()
        return PolicyVersionResult(policy_version_view(row, now), created=True)


def _version_row(
    document: PolicyDocument,
    *,
    version_id: uuid.UUID,
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    policy_id: uuid.UUID,
    version: int,
    content_hash: bytes,
    created_by: uuid.UUID,
    now: datetime,
) -> PolicyVersionRow:
    return PolicyVersionRow(
        id=version_id,
        tenant_id=tenant_id,
        agent_id=agent_id,
        policy_id=policy_id,
        version=version,
        limits=tuple(
            PolicyLimitRow(
                currency=limit.currency,
                per_transaction_max_minor=limit.per_transaction_max.amount_minor,
                approval_threshold_minor=limit.approval_threshold.amount_minor,
                daily_limit_minor=limit.daily_limit.amount_minor,
            )
            for limit in sorted(document.limits, key=lambda item: item.currency)
        ),
        allowed_merchants=tuple(sorted(document.allowed_merchants)),
        blocked_merchants=tuple(sorted(document.blocked_merchants)),
        valid_until=document.valid_until,
        content_hash=content_hash,
        created_by=created_by,
        effective_at=now,
        created_at=now,
    )
