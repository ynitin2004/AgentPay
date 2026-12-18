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

from agentpay.application.purchase_views import PurchaseRequestView, ReservationView
from agentpay.audit.records import audit_timestamp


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
        )


class PurchaseRequestListResponse(BaseModel):
    """API_SPEC §1.5 envelope of §6.15."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    data: list[PurchaseRequestResponse]
    next_cursor: str | None


def render_purchase_request(view: PurchaseRequestView) -> bytes:
    """The ``201`` body bytes (UTF-8 JSON) for one purchase request."""
    return PurchaseRequestResponse.of(view).model_dump_json().encode("utf-8")
