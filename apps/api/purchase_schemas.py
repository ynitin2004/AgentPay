"""Transport schemas of the purchase-request endpoints (API_SPEC §6.14-§6.16, §1.7).

The request model checks transport shape only: strict JSON types and no unknown field (``422
validation_error``). ``amount_minor`` is ``StrictInt``: a string such as ``"6499900"``, a bool,
or a number with a fraction or exponent (decoded as ``Decimal``, never ``float``) is refused
here and never parsed (ADR-081, DM-7). Ranges and text rules run in the use case.

``render_purchase_request`` writes the PurchaseRequest representation once; the create use case
stores those exact bytes for replay (API_SPEC §5.2), so the field order here is the order every
replay returns.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr

from agentpay.application.purchase_views import (
    ApprovalView,
    PurchaseRequestView,
    ReservationView,
)
from agentpay.audit.records import audit_timestamp
from apps.api.grant_schemas import PurchaseExecutionResponse, PurchaseGrantResponse


class CreatePurchaseRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    merchant_id: StrictStr
    amount_minor: StrictInt
    currency: StrictStr
    purpose: StrictStr
    description: StrictStr | None = None
    """Absent means none; an explicit ``null`` is refused before this model (§1.4)."""


class ReservationResponse(BaseModel):
    """API_SPEC §6.14 ``reservation``: status, UTC day and expiry only; no amount, limit,
    counter or ID (M3-01b)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: str
    budget_period: str
    expires_at: str

    @classmethod
    def of(cls, view: ReservationView) -> ReservationResponse:
        return cls(
            status=view.status.value,
            budget_period=view.budget_period.isoformat(),
            expires_at=audit_timestamp(view.expires_at),
        )


class ApproverResponse(BaseModel):
    """``approval.approver`` (API_SPEC §16.2): the deciding human, for human readers only."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    actor_type: str
    actor_id: str


class RevalidationResponse(BaseModel):
    """``approval.revalidation``: the approve-time evaluation, the creation one's value sets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision: str
    reason_codes: list[str]
    policy_version_id: str | None
    policy_version: int | None


class ApprovalResponse(BaseModel):
    """API_SPEC §16.2 ``approval``. ``approver`` and ``note`` are ``null`` in a view prepared
    for an agent reader (``as_seen_by_agent``, ADR-099); the renderer shows what the view
    holds and decides nothing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    action: str
    outcome: str
    approver: ApproverResponse | None
    note: str | None
    revalidation: RevalidationResponse | None
    decided_at: str

    @classmethod
    def of(cls, view: ApprovalView) -> ApprovalResponse:
        revalidation = view.revalidation
        return cls(
            approval_id=str(view.approval_id),
            action=view.action.value,
            outcome=view.outcome.value,
            approver=(
                None
                if view.approver_id is None
                else ApproverResponse(actor_type="human", actor_id=str(view.approver_id))
            ),
            note=view.note,
            revalidation=(
                None
                if revalidation is None
                else RevalidationResponse(
                    decision=revalidation.decision.value,
                    reason_codes=[code.value for code in revalidation.reason_codes],
                    policy_version_id=(
                        None
                        if revalidation.policy_version_id is None
                        else str(revalidation.policy_version_id)
                    ),
                    policy_version=revalidation.policy_version,
                )
            ),
            decided_at=audit_timestamp(view.decided_at),
        )


class PurchaseRequestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    tenant_id: str
    agent_id: str
    merchant_id: str
    amount_minor: int
    currency: str
    purpose: str
    description: str | None
    status: str
    decision: str
    reason_codes: list[str]
    policy_version_id: str | None
    policy_version: int | None
    reservation: ReservationResponse | None
    """Always present; ``null`` for every ``DENY`` and for requests created before M3."""
    created_at: str
    updated_at: str
    expires_at: str | None
    """M4 (§16.5): ``reservation.expires_at`` for every non-``DENY`` request, ``null`` for
    ``DENY``."""
    approval: ApprovalResponse | None
    """M4 (§16.2): always present; ``null`` until an approve or deny is recorded."""
    grant: PurchaseGrantResponse | None
    """M5 (§17.11): always present; ``null`` until a grant is issued."""
    execution: PurchaseExecutionResponse | None
    """M5 (§17.11): always present; ``null`` until the grant is claimed."""

    @classmethod
    def of(cls, view: PurchaseRequestView) -> PurchaseRequestResponse:
        return cls(
            request_id=str(view.request_id),
            tenant_id=str(view.tenant_id),
            agent_id=str(view.agent_id),
            merchant_id=view.merchant_id,
            amount_minor=view.amount_minor,
            currency=view.currency,
            purpose=view.purpose,
            description=view.description,
            status=view.status.value,
            decision=view.decision.value,
            reason_codes=[code.value for code in view.reason_codes],
            policy_version_id=(
                None if view.policy_version_id is None else str(view.policy_version_id)
            ),
            policy_version=view.policy_version,
            reservation=(
                None if view.reservation is None else ReservationResponse.of(view.reservation)
            ),
            created_at=audit_timestamp(view.created_at),
            updated_at=audit_timestamp(view.updated_at),
            expires_at=None if view.expires_at is None else audit_timestamp(view.expires_at),
            approval=None if view.approval is None else ApprovalResponse.of(view.approval),
            grant=None if view.grant is None else PurchaseGrantResponse.of(view.grant),
            execution=(
                None if view.execution is None else PurchaseExecutionResponse.of(view.execution)
            ),
        )


class PurchaseRequestListResponse(BaseModel):
    """API_SPEC §1.5 envelope of §6.15."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    data: list[PurchaseRequestResponse]
    next_cursor: str | None


def render_purchase_request(view: PurchaseRequestView) -> bytes:
    """The body bytes (UTF-8 JSON) for one purchase request: the ``201`` of creation, the
    ``200`` of approve and deny (both stored for replay), and the detail read. The caller passes
    the view its reader may see."""
    return PurchaseRequestResponse.of(view).model_dump_json().encode("utf-8")
