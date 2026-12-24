"""Transport schemas of the M5 grant and execution endpoints (API_SPEC §17.3-§17.6, §17.11).

Issue and revoke take no body. The execute body checks transport shape only: strict JSON types
and no unknown member (``422 validation_error``). ``amount_minor`` is ``StrictInt``, so a string,
a bool or a number with a fraction or exponent (decoded as ``Decimal``, never ``float``) is
refused here (ADR-081). ``grant_token`` is a server-owned name everywhere else (§1.4); its
shape, the merchant pattern, the amount range and the currency letters are checked by the
execute use case (``build_execution_input``), whose messages never quote the value.

Renderers write each representation once. ``render_execution`` is the ``202`` body the execute
use case stores for replay, so its field order is the order every replay returns. The token is
added to the issue and re-issue body at the last moment and is never held by a response model.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr

from agentpay.application.get_execution import ExecutionView
from agentpay.application.issue_grant import GrantView
from agentpay.application.purchase_views import PurchaseExecutionView, PurchaseGrantView
from agentpay.audit.records import audit_timestamp
from agentpay.domain.secret import Secret


class ExecuteGrantBody(BaseModel):
    """API_SPEC §17.4: the token, and the binding the caller asserts."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, hide_input_in_errors=True)

    grant_token: StrictStr
    merchant_id: StrictStr
    amount_minor: StrictInt
    currency: StrictStr

    def __repr__(self) -> str:
        return f"ExecuteGrantBody(merchant_id={self.merchant_id!r})"


class GrantResponse(BaseModel):
    """The Grant representation without ``grant_token`` (revoke, API_SPEC §17.3)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    grant_id: str
    request_id: str
    agent_id: str
    merchant_id: str
    amount_minor: int
    currency: str
    status: str
    expires_at: str
    created_at: str

    @classmethod
    def of(cls, view: GrantView) -> GrantResponse:
        return cls(
            grant_id=str(view.grant_id),
            request_id=str(view.request_id),
            agent_id=str(view.agent_id),
            merchant_id=view.merchant_id,
            amount_minor=view.amount_minor,
            currency=view.currency,
            status=view.status.value,
            expires_at=audit_timestamp(view.expires_at),
            created_at=audit_timestamp(view.created_at),
        )


class GrantIssueResponse(GrantResponse):
    """OpenAPI description of the issue and re-issue body only; ``render_grant`` writes it
    without ever putting the token into a model."""

    grant_token: str


class ExecutionResultResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    simulator_reference: str
    recorded_at: str


class ExecutionResponse(BaseModel):
    """The Execution representation (API_SPEC §17.5)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: str
    request_id: str
    grant_id: str
    agent_id: str
    merchant_id: str
    amount_minor: int
    currency: str
    status: str
    attempt_count: int
    result: ExecutionResultResponse | None
    failure_code: str | None
    created_at: str
    updated_at: str
    completed_at: str | None

    @classmethod
    def of(cls, view: ExecutionView) -> ExecutionResponse:
        result = view.result
        return cls(
            execution_id=str(view.execution_id),
            request_id=str(view.request_id),
            grant_id=str(view.grant_id),
            agent_id=str(view.agent_id),
            merchant_id=view.merchant_id,
            amount_minor=view.amount_minor,
            currency=view.currency,
            status=view.status.value,
            attempt_count=view.attempt_count,
            result=(
                None
                if result is None
                else ExecutionResultResponse(
                    simulator_reference=result.simulator_reference,
                    recorded_at=audit_timestamp(result.recorded_at),
                )
            ),
            failure_code=None if view.failure_code is None else view.failure_code.value,
            created_at=audit_timestamp(view.created_at),
            updated_at=audit_timestamp(view.updated_at),
            completed_at=None if view.completed_at is None else audit_timestamp(view.completed_at),
        )


class PurchaseGrantResponse(BaseModel):
    """``grant`` on the purchase representation (API_SPEC §17.11): never the token or hash."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    grant_id: str
    status: str
    expires_at: str

    @classmethod
    def of(cls, view: PurchaseGrantView) -> PurchaseGrantResponse:
        return cls(
            grant_id=str(view.grant_id),
            status=view.status.value,
            expires_at=audit_timestamp(view.expires_at),
        )


class PurchaseExecutionResponse(BaseModel):
    """``execution`` on the purchase representation (API_SPEC §17.11)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: str
    status: str

    @classmethod
    def of(cls, view: PurchaseExecutionView) -> PurchaseExecutionResponse:
        return cls(execution_id=str(view.execution_id), status=view.status.value)


def render_grant(view: GrantView, token: Secret | None = None) -> bytes:
    """The Grant representation as UTF-8 JSON; ``grant_token`` last and only when ``token`` is
    given (the issue ``201`` and re-issue ``200``). The bytes are sent and never stored."""
    body = GrantResponse.of(view).model_dump(mode="json")
    if token is not None:
        raw = token.reveal()
        if not isinstance(raw, str):
            raise TypeError("a grant token is text")
        body["grant_token"] = raw
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def render_execution(view: ExecutionView) -> bytes:
    """The Execution representation as UTF-8 JSON: the execute ``202`` (stored for replay) and
    ``GET /v1/executions/{execution_id}``."""
    return ExecutionResponse.of(view).model_dump_json().encode("utf-8")
