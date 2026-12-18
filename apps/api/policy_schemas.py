"""Transport schemas of the policy endpoints (API_SPEC §6.11-§6.13, §13.1).

Request models check transport shape only: strict JSON types and no unknown field (``422
validation_error``). Amounts are ``StrictInt``, so a string, a bool, or a number with a
fraction or exponent (decoded as ``Decimal``, never ``float``) is refused here and never
parsed (ADR-081, DM-7). Ranges and the §13.1 rules run in the use case.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr

from agentpay.application.policy_views import PolicyVersionView
from agentpay.audit.records import audit_timestamp
from agentpay.domain.principals import ActorType


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _Response(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PolicyLimitBody(_Request):
    currency: StrictStr
    per_transaction_max_minor: StrictInt
    approval_threshold_minor: StrictInt
    daily_limit_minor: StrictInt


class PutPolicyRequest(_Request):
    limits: list[PolicyLimitBody]
    allowed_merchants: list[StrictStr]
    blocked_merchants: list[StrictStr] = []
    valid_until: StrictStr | None = None
    """RFC 3339 with an explicit offset; parsed by the router, never from a number."""
    base_version: StrictInt | None
    """Required; ``null`` for the first version (ADR-082)."""


class PolicyLimitResponse(_Response):
    currency: str
    per_transaction_max_minor: int
    approval_threshold_minor: int
    daily_limit_minor: int


class CreatedByResponse(_Response):
    actor_type: str
    actor_id: str


class PolicyVersionResponse(_Response):
    policy_id: str
    policy_version_id: str
    agent_id: str
    version: int
    limits: list[PolicyLimitResponse]
    allowed_merchants: list[str]
    blocked_merchants: list[str]
    valid_until: str | None
    effective_at: str
    is_expired: bool
    created_by: CreatedByResponse
    created_at: str

    @classmethod
    def of(cls, view: PolicyVersionView) -> PolicyVersionResponse:
        return cls(
            policy_id=str(view.policy_id),
            policy_version_id=str(view.policy_version_id),
            agent_id=str(view.agent_id),
            version=view.version,
            limits=[
                PolicyLimitResponse(
                    currency=limit.currency,
                    per_transaction_max_minor=limit.per_transaction_max_minor,
                    approval_threshold_minor=limit.approval_threshold_minor,
                    daily_limit_minor=limit.daily_limit_minor,
                )
                for limit in view.limits
            ],
            allowed_merchants=list(view.allowed_merchants),
            blocked_merchants=list(view.blocked_merchants),
            valid_until=None if view.valid_until is None else audit_timestamp(view.valid_until),
            effective_at=audit_timestamp(view.effective_at),
            is_expired=view.is_expired,
            created_by=CreatedByResponse(
                actor_type=ActorType.HUMAN.value, actor_id=str(view.created_by)
            ),
            created_at=audit_timestamp(view.created_at),
        )


class PolicyVersionListResponse(_Response):
    data: list[PolicyVersionResponse]
    next_cursor: str | None
