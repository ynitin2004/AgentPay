"""``TrustedToolAdapter``: the non-LLM code that holds the agent credential and calls the API
(AGENT_RUNTIME §2; API_SPEC §20; ARCHITECTURE §20.1; ADR-036, ADR-113, ADR-118, ADR-183).

Its public surface is exactly AGENT_RUNTIME §2.2: the three tools, ``self_check``,
``issue_grant_and_execute`` and ``wait_for_execution``. There is no method for approve, deny,
policy, agent or credential administration, grant revocation, audit or webhooks; the API refuses
all of those to any agent credential anyway (R12), so the omission is defence in depth.

- Tool methods take untrusted arguments (they may come from a model) and validate them with
  ``tools`` before any call; they return ``ToolFailure`` instead of raising.
- ``get_purchase_status`` answers only for request IDs this adapter created (OQ-M8-8); any
  other ID is ``not_found`` with no call, so the agent cannot be used to probe IDs.
- ``issue_grant_and_execute`` is never driven by model output: the runner calls it, and the
  adapter refuses it unless the backend's last answer for that request was ``APPROVED`` (or
  ``AUTHORIZED``, the re-issue case). The binding sent to execute is copied from the grant
  response, never from a draft. The grant token lives in one local ``Secret`` for one
  issue-then-execute sequence and is never returned, stored on the adapter, logged or put in an
  exception (AGENT_RUNTIME §3.2).
- Retries (AGENT_RUNTIME §2.6, F-133, F-134): at most 3 attempts on a network error, ``500``,
  ``503`` or ``409 idempotency_in_progress``, honouring ``Retry-After``, reusing the same
  ``Idempotency-Key``. Nothing else is retried. A lost grant-issue response is handled by
  issuing again (re-issue returns a new token for the same grant, ADR-118); one execute key is
  kept per grant, so every retry of one grant replays the same durable execution.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final

from agentpay.agent_runtime.api_client import (
    INVALID_RESPONSE,
    AgentApiClient,
    AgentApiError,
    ApiResponse,
)
from agentpay.agent_runtime.tools import (
    AllowedMerchants,
    PurchaseCreated,
    PurchaseStatus,
    ToolArgumentError,
    ToolErrorCategory,
    ToolFailure,
    is_merchant_id,
    is_request_id,
    parse_create_purchase_arguments,
    parse_list_allowed_merchants_arguments,
    parse_status_arguments,
)
from agentpay.domain.secret import Secret

logger = logging.getLogger(__name__)

REQUIRED_SCOPES: Final = ("purchase:create", "purchase:read", "execution:create", "execution:read")
"""The one credential's four scopes (AGENT_RUNTIME §2.4)."""
MAX_ATTEMPTS: Final = 3
DEFAULT_RETRY_DELAY_SECONDS: Final = 1.0
MAX_RETRY_DELAY_SECONDS: Final = 30.0
"""A longer ``Retry-After`` ends the attempts and is passed to the caller as ``retry_after``."""
DEFAULT_EXECUTION_TIMEOUT_SECONDS: Final = 60.0
DEFAULT_EXECUTION_POLL_SECONDS: Final = 0.5
GRANT_ISSUABLE_STATUSES: Final = frozenset({"APPROVED", "AUTHORIZED"})

_GRANT_TOKEN: Final = re.compile(r"grt_[A-Za-z0-9_-]{43}", re.ASCII)
_RETRYABLE_STATUSES: Final = frozenset({500, 502, 503, 504})


@dataclass(frozen=True, slots=True)
class SelfCheck:
    """``GET /v1/agents/me``, reduced to what the runner needs. No IDs."""

    agent_status: str
    scopes: tuple[str, ...]
    missing_scopes: tuple[str, ...]
    ok: bool = field(default=True, init=False)


@dataclass(frozen=True, slots=True)
class ExecutionStarted:
    """Grant issued and execution claimed. Never carries the grant token."""

    request_id: str
    grant_id: str
    grant_status: str
    grant_expires_at: str
    execution_id: str
    execution_status: str
    replayed: bool
    ok: bool = field(default=True, init=False)


@dataclass(frozen=True, slots=True)
class ExecutionStatus:
    """``GET /v1/executions/{id}``; ``timed_out`` when still ``PENDING`` at the deadline."""

    execution_id: str
    status: str
    attempt_count: int
    failure_code: str | None
    timed_out: bool
    ok: bool = field(default=True, init=False)


class _MalformedResponse(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(f"malformed response: status={status}")
        self.status = status


def _classify(error: AgentApiError) -> tuple[ToolErrorCategory, bool]:
    """API_SPEC §20.5: the category and whether the same call may be retried."""
    status, code = error.status, error.code
    if status is None or status in _RETRYABLE_STATUSES:
        return ToolErrorCategory.TEMPORARILY_UNAVAILABLE, True
    if status == 409 and code == "idempotency_in_progress":
        return ToolErrorCategory.TEMPORARILY_UNAVAILABLE, True
    if status == 401:
        return ToolErrorCategory.AUTHENTICATION_FAILED, False
    if status == 403:
        return ToolErrorCategory.NOT_PERMITTED, False
    if status == 404:
        return ToolErrorCategory.NOT_FOUND, False
    if status == 422:
        return ToolErrorCategory.INVALID_ARGUMENTS, False
    if status == 429:
        return ToolErrorCategory.RATE_LIMITED, False
    if status == 409 and code == "idempotency_key_conflict":
        return ToolErrorCategory.ADAPTER_ERROR, False
    if status == 409:
        # Grant issue and execute state refusals (purchase_request_not_approved,
        # grant_not_usable, revalidation): the backend said no; problem_code says why.
        return ToolErrorCategory.NOT_PERMITTED, False
    if 500 <= status < 600:
        return ToolErrorCategory.TEMPORARILY_UNAVAILABLE, False
    # 400 (idempotency header), 413, 415 and anything unlisted: the adapter sent it wrong.
    return ToolErrorCategory.ADAPTER_ERROR, False


def _failure(error: AgentApiError, category: ToolErrorCategory) -> ToolFailure:
    return ToolFailure(
        category, retry_after=error.retry_after, status=error.status, problem_code=error.code
    )


def _malformed(status: int) -> ToolFailure:
    return ToolFailure(
        ToolErrorCategory.ADAPTER_ERROR, status=status, problem_code=INVALID_RESPONSE
    )


def _str(body: dict[str, Any], name: str, status: int) -> str:
    value = body.get(name)
    if type(value) is not str:
        raise _MalformedResponse(status)
    return value


def _optional_str(body: dict[str, Any], name: str, status: int) -> str | None:
    value = body.get(name)
    if value is not None and type(value) is not str:
        raise _MalformedResponse(status)
    return value


def _int(body: dict[str, Any], name: str, status: int) -> int:
    value = body.get(name)
    if type(value) is not int:
        raise _MalformedResponse(status)
    return value


def _uuid(body: dict[str, Any], name: str, status: int) -> str:
    value = body.get(name)
    if not is_request_id(value):
        raise _MalformedResponse(status)
    return str(value)


def _optional_object(body: dict[str, Any], name: str, status: int) -> dict[str, Any] | None:
    value = body.get(name)
    if value is not None and not isinstance(value, dict):
        raise _MalformedResponse(status)
    return value


def _str_list(body: dict[str, Any], name: str, status: int) -> tuple[str, ...]:
    value = body.get(name)
    if not isinstance(value, list) or not all(type(item) is str for item in value):
        raise _MalformedResponse(status)
    return tuple(value)


def _new_key() -> str:
    return str(uuid.uuid4())


class TrustedToolAdapter:
    """Constructed with an ``AgentApiClient`` (which holds the agent credential) and nothing
    else that carries authority: no human token, no simulator token."""

    def __init__(
        self,
        client: AgentApiClient,
        *,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
        new_key: Callable[[], str] = _new_key,
    ) -> None:
        self._client = client
        self._sleep = sleep
        self._monotonic = monotonic
        self._new_key = new_key
        # request_id -> the purchase status the backend last reported (OQ-M8-8, §2.3).
        self._requests: dict[str, str] = {}
        self._executions: set[str] = set()
        # grant_id -> the execute Idempotency-Key, reused for every retry of that grant.
        self._execute_keys: dict[str, str] = {}

    def __repr__(self) -> str:
        return "TrustedToolAdapter(...)"

    # --- Tools (model-reachable arguments) ---------------------------------------------------

    def create_purchase_request(self, arguments: object) -> PurchaseCreated | ToolFailure:
        try:
            purchase = parse_create_purchase_arguments(arguments)
        except ToolArgumentError as error:
            return ToolFailure(ToolErrorCategory.INVALID_ARGUMENTS, fields=error.fields)
        key = self._new_key()
        body = purchase.body()
        answer = self._call(
            "create_purchase_request",
            lambda: self._client.post("/v1/purchase-requests", body=body, idempotency_key=key),
        )
        if isinstance(answer, ToolFailure):
            return answer
        try:
            created = self._purchase_created(answer)
        except _MalformedResponse as error:
            return _malformed(error.status)
        self._requests[created.request_id] = created.status
        return created

    def get_purchase_status(self, arguments: object) -> PurchaseStatus | ToolFailure:
        try:
            request_id = parse_status_arguments(arguments)
        except ToolArgumentError as error:
            return ToolFailure(ToolErrorCategory.INVALID_ARGUMENTS, fields=error.fields)
        if request_id not in self._requests:
            return ToolFailure(ToolErrorCategory.NOT_FOUND)
        answer = self._call(
            "get_purchase_status",
            lambda: self._client.get(f"/v1/purchase-requests/{request_id}"),
        )
        if isinstance(answer, ToolFailure):
            return answer
        try:
            status, execution_id = self._purchase_status(answer, request_id)
        except _MalformedResponse as error:
            return _malformed(error.status)
        self._requests[request_id] = status.status
        if status.execution_status != "FAILED" or execution_id is None:
            return status
        execution = self._read_execution(execution_id)
        if isinstance(execution, ToolFailure):
            return execution
        return PurchaseStatus(
            request_id=status.request_id,
            status=status.status,
            decision=status.decision,
            reason_codes=status.reason_codes,
            merchant_id=status.merchant_id,
            amount_minor=status.amount_minor,
            currency=status.currency,
            expires_at=status.expires_at,
            approval_outcome=status.approval_outcome,
            execution_status=status.execution_status,
            failure_code=execution.failure_code,
        )

    def list_agent_allowed_merchants(
        self, arguments: object = None
    ) -> AllowedMerchants | ToolFailure:
        try:
            parse_list_allowed_merchants_arguments(arguments)
        except ToolArgumentError as error:
            return ToolFailure(ToolErrorCategory.INVALID_ARGUMENTS, fields=error.fields)
        answer = self._call(
            "list_agent_allowed_merchants",
            lambda: self._client.get("/v1/agents/me/allowed-merchants"),
        )
        if isinstance(answer, ToolFailure):
            return answer
        try:
            merchant_ids = _str_list(answer.body, "merchant_ids", answer.status)
        except _MalformedResponse as error:
            return _malformed(error.status)
        # Only slugs reach a caller that may place them in a model's data message (§20.4).
        if not all(is_merchant_id(merchant_id) for merchant_id in merchant_ids):
            return _malformed(answer.status)
        return AllowedMerchants(merchant_ids=merchant_ids)

    # --- Deterministic operations (never driven by model output) -----------------------------

    def self_check(self) -> SelfCheck | ToolFailure:
        answer = self._call("self_check", lambda: self._client.get("/v1/agents/me"))
        if isinstance(answer, ToolFailure):
            return answer
        try:
            agent_status = _str(answer.body, "status", answer.status)
            credential = _optional_object(answer.body, "credential", answer.status)
            if credential is None:
                raise _MalformedResponse(answer.status)
            scopes = _str_list(credential, "scopes", answer.status)
        except _MalformedResponse as error:
            return _malformed(error.status)
        missing = tuple(scope for scope in REQUIRED_SCOPES if scope not in scopes)
        return SelfCheck(agent_status=agent_status, scopes=scopes, missing_scopes=missing)

    def issue_grant_and_execute(self, request_id: str) -> ExecutionStarted | ToolFailure:
        if not is_request_id(request_id) or request_id not in self._requests:
            return ToolFailure(ToolErrorCategory.NOT_FOUND)
        if self._requests[request_id] not in GRANT_ISSUABLE_STATUSES:
            # AGENT_RUNTIME §2.3: only a backend-reported APPROVED starts a grant.
            return ToolFailure(ToolErrorCategory.NOT_PERMITTED)
        issued = self._call(
            "issue_grant",
            lambda: self._client.post(f"/v1/purchase-requests/{request_id}/authorization"),
        )
        if isinstance(issued, ToolFailure):
            return issued
        try:
            grant_id = _uuid(issued.body, "grant_id", issued.status)
            if _uuid(issued.body, "request_id", issued.status) != request_id:
                raise _MalformedResponse(issued.status)
            merchant_id = _str(issued.body, "merchant_id", issued.status)
            amount_minor = _int(issued.body, "amount_minor", issued.status)
            currency = _str(issued.body, "currency", issued.status)
            grant_status = _str(issued.body, "status", issued.status)
            grant_expires_at = _str(issued.body, "expires_at", issued.status)
            raw_token = issued.body.get("grant_token")
            if type(raw_token) is not str or _GRANT_TOKEN.fullmatch(raw_token) is None:
                raise _MalformedResponse(issued.status)
            token = Secret(raw_token)
        except _MalformedResponse as error:
            return _malformed(error.status)
        finally:
            # The response object is the only other holder of the raw token.
            del issued
        self._requests[request_id] = "AUTHORIZED"
        key = self._execute_keys.setdefault(grant_id, self._new_key())

        def execute() -> ApiResponse:
            return self._client.post(
                f"/v1/authorizations/{grant_id}/execute",
                body={
                    "grant_token": token.reveal(),
                    "merchant_id": merchant_id,
                    "amount_minor": amount_minor,
                    "currency": currency,
                },
                idempotency_key=key,
            )

        answer = self._call("execute", execute)
        if isinstance(answer, ToolFailure):
            return answer
        try:
            execution_id = _uuid(answer.body, "execution_id", answer.status)
            execution_status = _str(answer.body, "status", answer.status)
        except _MalformedResponse as error:
            return _malformed(error.status)
        self._requests[request_id] = "EXECUTING"
        self._executions.add(execution_id)
        return ExecutionStarted(
            request_id=request_id,
            grant_id=grant_id,
            grant_status=grant_status,
            grant_expires_at=grant_expires_at,
            execution_id=execution_id,
            execution_status=execution_status,
            replayed=answer.replayed,
        )

    def wait_for_execution(
        self,
        execution_id: str,
        *,
        timeout_seconds: float = DEFAULT_EXECUTION_TIMEOUT_SECONDS,
        poll_interval_seconds: float = DEFAULT_EXECUTION_POLL_SECONDS,
    ) -> ExecutionStatus | ToolFailure:
        if execution_id not in self._executions:
            return ToolFailure(ToolErrorCategory.NOT_FOUND)
        deadline = self._monotonic() + timeout_seconds
        while True:
            execution = self._read_execution(execution_id)
            if isinstance(execution, ToolFailure) or execution.status != "PENDING":
                return execution
            if self._monotonic() >= deadline:
                return ExecutionStatus(
                    execution_id=execution.execution_id,
                    status=execution.status,
                    attempt_count=execution.attempt_count,
                    failure_code=execution.failure_code,
                    timed_out=True,
                )
            self._sleep(poll_interval_seconds)

    # --- Internals ---------------------------------------------------------------------------

    def _call(self, operation: str, send: Callable[[], ApiResponse]) -> ApiResponse | ToolFailure:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                return send()
            except AgentApiError as error:
                category, retryable = _classify(error)
                delay = (
                    float(error.retry_after)
                    if error.retry_after is not None
                    else DEFAULT_RETRY_DELAY_SECONDS * attempt
                )
                if not retryable or attempt == MAX_ATTEMPTS or delay > MAX_RETRY_DELAY_SECONDS:
                    logger.info(
                        "agent_runtime.call_failed operation=%s status=%s code=%s attempt=%d",
                        operation,
                        error.status,
                        error.code,
                        attempt,
                    )
                    return _failure(error, category)
                logger.warning(
                    "agent_runtime.retry operation=%s status=%s code=%s attempt=%d delay=%.1f",
                    operation,
                    error.status,
                    error.code,
                    attempt,
                    delay,
                )
                self._sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    def _read_execution(self, execution_id: str) -> ExecutionStatus | ToolFailure:
        answer = self._call(
            "get_execution", lambda: self._client.get(f"/v1/executions/{execution_id}")
        )
        if isinstance(answer, ToolFailure):
            return answer
        try:
            return ExecutionStatus(
                execution_id=_uuid(answer.body, "execution_id", answer.status),
                status=_str(answer.body, "status", answer.status),
                attempt_count=_int(answer.body, "attempt_count", answer.status),
                failure_code=_optional_str(answer.body, "failure_code", answer.status),
                timed_out=False,
            )
        except _MalformedResponse as error:
            return _malformed(error.status)

    @staticmethod
    def _purchase_fields(answer: ApiResponse) -> dict[str, Any]:
        body, status = answer.body, answer.status
        return {
            "request_id": _uuid(body, "request_id", status),
            "status": _str(body, "status", status),
            "decision": _str(body, "decision", status),
            "reason_codes": _str_list(body, "reason_codes", status),
            "merchant_id": _str(body, "merchant_id", status),
            "amount_minor": _int(body, "amount_minor", status),
            "currency": _str(body, "currency", status),
            "expires_at": _optional_str(body, "expires_at", status),
        }

    def _purchase_created(self, answer: ApiResponse) -> PurchaseCreated:
        return PurchaseCreated(**self._purchase_fields(answer), replayed=answer.replayed)

    def _purchase_status(
        self, answer: ApiResponse, request_id: str
    ) -> tuple[PurchaseStatus, str | None]:
        fields = self._purchase_fields(answer)
        if fields["request_id"] != request_id:
            raise _MalformedResponse(answer.status)
        approval = _optional_object(answer.body, "approval", answer.status)
        execution = _optional_object(answer.body, "execution", answer.status)
        approval_outcome = (
            None if approval is None else _optional_str(approval, "outcome", answer.status)
        )
        execution_status = None if execution is None else _str(execution, "status", answer.status)
        execution_id = (
            None if execution is None else _uuid(execution, "execution_id", answer.status)
        )
        status = PurchaseStatus(
            **fields,
            approval_outcome=approval_outcome,
            execution_status=execution_status,
            failure_code=None,
        )
        return status, execution_id
