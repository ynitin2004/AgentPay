"""The deterministic agent flow shared by the scripted and LLM modes (AGENT_RUNTIME §3.1 steps
1-8, §3.3, §3.4; ARCHITECTURE §20.1-§20.2; ADR-174, ADR-183).

``Runner`` is constructed with a ``TrustedToolAdapter`` (which holds the agent credential) and
an ``ApprovalWaiter`` callable, and with nothing that carries human authority. While a purchase
is ``PENDING_APPROVAL`` the runner calls the waiter once and then only polls the purchase with
the agent credential: whoever supplied the waiter (the ``make demo`` harness, or the CLI, which
tells the person to use the console) decides how a human approves. The runner cannot approve,
even through a bug, because nothing it holds can.

Grant issue and execute run only after the backend itself reports ``APPROVED`` (from the create
response or a status read), never on a draft or a model's word (AGENT_RUNTIME §2.3).

Exit codes (§3.4): 0 purchase ``SUCCEEDED``; 1 a step failed (API error, unexpected state or
decision, timeout); 2 configuration (invalid credential, missing scope, agent not ``ACTIVE``).
The ``make demo`` harness adds its simulator check on top of exit 0.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Final

from agentpay.agent_runtime import messages
from agentpay.agent_runtime.adapter import (
    DEFAULT_EXECUTION_POLL_SECONDS,
    DEFAULT_EXECUTION_TIMEOUT_SECONDS,
    TrustedToolAdapter,
)
from agentpay.agent_runtime.api_client import AgentApiClient, AgentClientConfigurationError
from agentpay.agent_runtime.tools import PurchaseStatus, ToolErrorCategory, ToolFailure
from agentpay.domain.secret import Secret

EXIT_OK: Final = 0
EXIT_STEP_FAILED: Final = 1
EXIT_CONFIGURATION: Final = 2

DEFAULT_APPROVAL_POLL_SECONDS: Final = 2.0
DEFAULT_APPROVAL_TIMEOUT_SECONDS: Final = 600.0

SCRIPTED_PURCHASE: Final[Mapping[str, object]] = MappingProxyType(
    {
        "merchant_id": "merchant-demo-store",
        # Above the demo policy's approval threshold and within every other limit, so
        # ``make demo`` always takes the approval path and is never denied.
        "amount_minor": 2_499_900,
        "currency": "INR",
        "purpose": "Synthetic demo purchase (no real payment)",
        "description": None,
    }
)
"""The fixed purchase of the scripted mode (AGENT_RUNTIME §3.1 step 3)."""

ApprovalWaiter = Callable[[str], None]
"""Called once with the ``request_id`` when the backend reports ``PENDING_APPROVAL``. Supplied
by the caller (ADR-174); the runner never learns how, or by whom, the purchase is approved."""


@dataclass(frozen=True, slots=True)
class RunnerTimings:
    approval_poll_seconds: float = DEFAULT_APPROVAL_POLL_SECONDS
    approval_timeout_seconds: float = DEFAULT_APPROVAL_TIMEOUT_SECONDS
    execution_poll_seconds: float = DEFAULT_EXECUTION_POLL_SECONDS
    execution_timeout_seconds: float = DEFAULT_EXECUTION_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class RunOutcome:
    """What the caller needs after a run. ``failure`` is the ``FAILED: ...`` line without the
    prefix (the caller prints it on stderr); ``execution_id`` is for the harness's simulator
    check and is never placed in model input."""

    exit_code: int
    request_id: str | None = None
    execution_id: str | None = None
    purchase_status: str | None = None
    failure: str | None = None


def _wire_status(failure: ToolFailure) -> str:
    return str(failure.status) if failure.status is not None else failure.error.value


def _failure_code(failure: ToolFailure) -> str | None:
    if failure.problem_code is not None:
        return failure.problem_code
    if failure.fields:
        return "fields " + ",".join(failure.fields)
    return None


def _parse_timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


class Runner:
    """One purchase per ``run``. Holds the adapter and the waiter, nothing else of authority."""

    def __init__(
        self,
        adapter: TrustedToolAdapter,
        approval_waiter: ApprovalWaiter,
        *,
        emit: Callable[[str], None],
        timings: RunnerTimings = RunnerTimings(),
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._adapter = adapter
        self._approval_waiter = approval_waiter
        self._emit = emit
        self._timings = timings
        self._sleep = sleep
        self._monotonic = monotonic
        self._now = now

    def __repr__(self) -> str:
        return "Runner(...)"

    def run(self, draft: Mapping[str, object]) -> RunOutcome:
        """Steps 1-8 for one validated-or-not draft; the adapter validates it again."""
        # Step 1: self-check.
        check = self._adapter.self_check()
        if isinstance(check, ToolFailure):
            code = (
                EXIT_CONFIGURATION
                if check.error is ToolErrorCategory.AUTHENTICATION_FAILED
                else EXIT_STEP_FAILED
            )
            return self._fail(code, "self_check", _wire_status(check), _failure_code(check))
        self._emit(messages.self_check_line(check.agent_status, check.scopes))
        if check.missing_scopes:
            return self._fail(
                EXIT_CONFIGURATION, "self_check", "missing scopes", ", ".join(check.missing_scopes)
            )
        if check.agent_status != "ACTIVE":
            return self._fail(EXIT_CONFIGURATION, "self_check", f"agent {check.agent_status}", None)

        # Step 2: the draft's merchant must be on the allow-list.
        merchants = self._adapter.list_agent_allowed_merchants()
        if isinstance(merchants, ToolFailure):
            return self._fail(
                EXIT_STEP_FAILED,
                "list_agent_allowed_merchants",
                _wire_status(merchants),
                _failure_code(merchants),
            )
        merchant_id = draft.get("merchant_id")
        merchant_label = merchant_id if isinstance(merchant_id, str) else "(no merchant)"
        allowed = merchant_id in merchants.merchant_ids
        self._emit(
            messages.allowed_merchants_line(len(merchants.merchant_ids), merchant_label, allowed)
        )
        if not allowed:
            return self._fail(
                EXIT_STEP_FAILED, "list_agent_allowed_merchants", "merchant not allowed", None
            )

        # Steps 3-4: create and report the backend's decision.
        created = self._adapter.create_purchase_request(dict(draft))
        if isinstance(created, ToolFailure):
            return self._fail(
                EXIT_STEP_FAILED,
                "create_purchase_request",
                _wire_status(created),
                _failure_code(created),
            )
        request_id = created.request_id
        self._emit(
            messages.created_line(
                request_id, created.status, created.decision, created.reason_codes
            )
        )
        self._emit(messages.explanation_line(created.reason_codes))
        status = created.status

        # Step 5: approval is the caller's business; the runner only waits and reads.
        if status == "PENDING_APPROVAL":
            waited = self._wait_for_approval(request_id, created.expires_at)
            if isinstance(waited, RunOutcome):
                return waited
            status = waited.status
        if status != "APPROVED":
            return self._fail(EXIT_STEP_FAILED, "decision", status, None, request_id=request_id)

        # Step 6: grant and execute, only on the backend's APPROVED.
        started = self._adapter.issue_grant_and_execute(request_id)
        if isinstance(started, ToolFailure):
            return self._fail(
                EXIT_STEP_FAILED,
                "issue_grant_and_execute",
                _wire_status(started),
                _failure_code(started),
                request_id=request_id,
            )
        self._emit(
            messages.grant_line(started.grant_id, started.grant_status, started.grant_expires_at)
        )
        self._emit(
            messages.execution_claimed_line(
                started.execution_id, started.execution_status, started.replayed
            )
        )
        execution_id = started.execution_id

        # Step 7: poll the execution until terminal or timeout.
        execution = self._adapter.wait_for_execution(
            execution_id,
            timeout_seconds=self._timings.execution_timeout_seconds,
            poll_interval_seconds=self._timings.execution_poll_seconds,
        )
        if isinstance(execution, ToolFailure):
            return self._fail(
                EXIT_STEP_FAILED,
                "wait_for_execution",
                _wire_status(execution),
                _failure_code(execution),
                request_id=request_id,
                execution_id=execution_id,
            )
        self._emit(
            messages.execution_final_line(
                execution_id, execution.status, execution.attempt_count, execution.failure_code
            )
        )
        if execution.timed_out:
            return self._fail(
                EXIT_STEP_FAILED,
                "wait_for_execution",
                "timeout",
                execution.status,
                request_id=request_id,
                execution_id=execution_id,
            )
        if execution.status != "SUCCEEDED":
            return self._fail(
                EXIT_STEP_FAILED,
                "execution",
                execution.status,
                execution.failure_code,
                request_id=request_id,
                execution_id=execution_id,
            )

        # Step 8: report only the durable backend result.
        final = self._adapter.get_purchase_status({"request_id": request_id})
        if isinstance(final, ToolFailure):
            return self._fail(
                EXIT_STEP_FAILED,
                "get_purchase_status",
                _wire_status(final),
                _failure_code(final),
                request_id=request_id,
                execution_id=execution_id,
            )
        self._emit(messages.purchase_final_line(request_id, final.status))
        if final.status != "SUCCEEDED":
            return self._fail(
                EXIT_STEP_FAILED,
                "purchase",
                final.status,
                final.failure_code,
                request_id=request_id,
                execution_id=execution_id,
            )
        return RunOutcome(
            exit_code=EXIT_OK,
            request_id=request_id,
            execution_id=execution_id,
            purchase_status=final.status,
        )

    def _wait_for_approval(
        self, request_id: str, expires_at: str | None
    ) -> PurchaseStatus | RunOutcome:
        self._emit(messages.waiting_line(request_id))
        self._approval_waiter(request_id)
        start = self._monotonic()
        deadline = start + self._timings.approval_timeout_seconds
        reason = "timeout"
        expiry = _parse_timestamp(expires_at)
        if expiry is not None:
            until_expiry = max(0.0, (expiry - self._now()).total_seconds())
            if start + until_expiry < deadline:
                deadline, reason = start + until_expiry, "expired"
        while True:
            status = self._adapter.get_purchase_status({"request_id": request_id})
            if isinstance(status, ToolFailure):
                return self._fail(
                    EXIT_STEP_FAILED,
                    "approval",
                    _wire_status(status),
                    _failure_code(status),
                    request_id=request_id,
                )
            if status.status != "PENDING_APPROVAL":
                self._emit(
                    messages.approval_result_line(
                        request_id, status.status, status.approval_outcome
                    )
                )
                return status
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                return self._fail(
                    EXIT_STEP_FAILED, "approval", reason, "PENDING_APPROVAL", request_id=request_id
                )
            self._sleep(min(self._timings.approval_poll_seconds, remaining))

    @staticmethod
    def _fail(
        exit_code: int,
        step: str,
        status: str,
        code: str | None,
        *,
        request_id: str | None = None,
        execution_id: str | None = None,
    ) -> RunOutcome:
        return RunOutcome(
            exit_code=exit_code,
            request_id=request_id,
            execution_id=execution_id,
            failure=messages.failed_line(step, status, code),
        )


def run_agent(
    base_url: str,
    credential: Secret,
    approval_waiter: ApprovalWaiter,
    draft: Mapping[str, object],
    *,
    emit: Callable[[str], None],
    timings: RunnerTimings = RunnerTimings(),
    client_factory: Callable[[str, Secret], AgentApiClient] = AgentApiClient,
) -> RunOutcome:
    """Build the client, adapter and runner from the agent credential alone and run one draft.

    The composition both the CLI and the ``make demo`` harness use; ``client_factory`` lets a
    test give the client a mock transport."""
    try:
        client = client_factory(base_url, credential)
    except AgentClientConfigurationError as error:
        # The message names the problem, never the credential (api_client).
        return RunOutcome(
            exit_code=EXIT_CONFIGURATION,
            failure=messages.failed_line("configuration", str(error), None),
        )
    with client:
        runner = Runner(TrustedToolAdapter(client), approval_waiter, emit=emit, timings=timings)
        return runner.run(draft)
