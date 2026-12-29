"""The deterministic runner (AGENT_RUNTIME §3.1-§3.4; ARCHITECTURE §20.1-§20.2; ADR-174,
ADR-183; M8-02b) against an in-memory API on ``httpx2.MockTransport``. No network, no Docker."""

from __future__ import annotations

import inspect
from collections.abc import Callable

import pytest

from agentpay.agent_runtime.adapter import TrustedToolAdapter
from agentpay.agent_runtime.runner import (
    EXIT_CONFIGURATION,
    EXIT_OK,
    EXIT_STEP_FAILED,
    SCRIPTED_PURCHASE,
    Runner,
    RunnerTimings,
    RunOutcome,
    run_agent,
)
from agentpay.domain.secret import Secret
from tests.unit.agent_api_fake import (
    BASE_URL,
    CREDENTIAL,
    EXECUTION_ID,
    GRANT_ID,
    GRANT_TOKEN,
    REQUEST_ID,
    FakeAgentApi,
)


class Clock:
    """Fake monotonic time; ``sleep`` advances it."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class Harness:
    """Builds a runner over ``FakeAgentApi`` and records every emitted line."""

    def __init__(self, api: FakeAgentApi, *, timings: RunnerTimings | None = None) -> None:
        self.api = api
        self.clock = Clock()
        self.lines: list[str] = []
        self.waits: list[str] = []
        self.on_wait: Callable[[], None] = lambda: None
        client = api.client_factory()(BASE_URL, Secret(CREDENTIAL))
        adapter = TrustedToolAdapter(client, sleep=self.clock.sleep, monotonic=self.clock.monotonic)
        self.runner = Runner(
            adapter,
            self._wait,
            emit=self.lines.append,
            timings=timings or RunnerTimings(),
            sleep=self.clock.sleep,
            monotonic=self.clock.monotonic,
        )

    def _wait(self, request_id: str) -> None:
        self.waits.append(request_id)
        self.on_wait()

    def run(self) -> RunOutcome:
        return self.runner.run(SCRIPTED_PURCHASE)

    def output(self) -> str:
        return "\n".join(self.lines)


def assert_no_secret_in(text: str) -> None:
    assert CREDENTIAL not in text
    assert GRANT_TOKEN not in text
    assert "grt_" not in text and "agp_" not in text


def test_approval_needed_waits_for_the_caller_then_executes() -> None:
    harness = Harness(FakeAgentApi(initial_status="PENDING_APPROVAL"))
    harness.on_wait = harness.api.approve

    outcome = harness.run()

    assert outcome == RunOutcome(
        exit_code=EXIT_OK,
        request_id=REQUEST_ID,
        execution_id=EXECUTION_ID,
        purchase_status="SUCCEEDED",
    )
    assert harness.waits == [REQUEST_ID]
    assert harness.api.paths() == [
        "GET /v1/agents/me",
        "GET /v1/agents/me/allowed-merchants",
        "POST /v1/purchase-requests",
        f"GET /v1/purchase-requests/{REQUEST_ID}",
        f"POST /v1/purchase-requests/{REQUEST_ID}/authorization",
        f"POST /v1/authorizations/{GRANT_ID}/execute",
        f"GET /v1/executions/{EXECUTION_ID}",
        f"GET /v1/executions/{EXECUTION_ID}",
        f"GET /v1/purchase-requests/{REQUEST_ID}",
    ]
    assert harness.lines == [
        "agent self-check: ACTIVE, scopes execution:create, execution:read, purchase:create, "
        "purchase:read",
        "allowed merchants: 1; merchant-demo-store is in the list",
        f"purchase {REQUEST_ID} created: PENDING_APPROVAL (REQUIRE_HUMAN_APPROVAL; "
        "AMOUNT_ABOVE_APPROVAL_THRESHOLD)",
        "decision: This purchase needs a human approver. I cannot approve it.",
        f"purchase {REQUEST_ID} waiting for human approval",
        f"purchase {REQUEST_ID} approval result: APPROVED (approval outcome APPROVED)",
        f"grant {GRANT_ID} issued: ISSUED until 2026-12-28T10:05:00.000000Z",
        f"execution {EXECUTION_ID} claimed: PENDING",
        f"execution {EXECUTION_ID}: SUCCEEDED after 1 attempt(s), failure_code None",
        f"purchase {REQUEST_ID}: SUCCEEDED",
    ]
    assert_no_secret_in(harness.output())


def test_runtime_never_calls_a_human_route_and_sends_only_the_agent_credential() -> None:
    harness = Harness(FakeAgentApi(initial_status="PENDING_APPROVAL"))
    harness.on_wait = harness.api.approve

    harness.run()

    for request in harness.api.requests:
        assert request.headers["Authorization"] == f"Bearer {CREDENTIAL}"
        assert not request.url.path.endswith(("/approve", "/deny"))


def test_no_approval_needed_never_calls_the_waiter() -> None:
    harness = Harness(FakeAgentApi(initial_status="APPROVED"))

    outcome = harness.run()

    assert outcome.exit_code == EXIT_OK
    assert harness.waits == []
    assert "decision: This purchase is within my policy." in harness.lines
    assert not any("waiting for human approval" in line for line in harness.lines)


def test_policy_denial_stops_before_any_grant() -> None:
    harness = Harness(FakeAgentApi(initial_status="DENIED"))

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == "FAILED: decision -> DENIED"
    assert outcome.request_id == REQUEST_ID
    assert "decision: The amount is above my per-purchase limit." in harness.lines
    assert not any("/authorization" in path for path in harness.api.paths())
    assert harness.waits == []


def test_human_denial_while_waiting_stops_before_any_grant() -> None:
    harness = Harness(FakeAgentApi(initial_status="PENDING_APPROVAL"))
    harness.on_wait = harness.api.deny

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == "FAILED: decision -> DENIED"
    assert f"purchase {REQUEST_ID} approval result: DENIED (approval outcome DENIED)" in (
        harness.lines
    )
    assert not any("/authorization" in path for path in harness.api.paths())


def test_approval_timeout_when_no_one_approves() -> None:
    timings = RunnerTimings(approval_poll_seconds=2.0, approval_timeout_seconds=5.0)
    harness = Harness(FakeAgentApi(initial_status="PENDING_APPROVAL"), timings=timings)

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == "FAILED: approval -> timeout PENDING_APPROVAL"
    assert harness.waits == [REQUEST_ID]
    # Polls every 2 s; the last sleep is cut to the deadline.
    assert harness.clock.sleeps == [2.0, 2.0, 1.0]
    assert not any("/authorization" in path for path in harness.api.paths())


def test_approval_wait_stops_at_the_request_expiry_when_that_comes_first() -> None:
    timings = RunnerTimings(approval_timeout_seconds=600.0)
    api = FakeAgentApi(initial_status="PENDING_APPROVAL", expires_at="2000-01-01T00:00:00Z")
    harness = Harness(api, timings=timings)

    outcome = harness.run()

    assert outcome.failure == "FAILED: approval -> expired PENDING_APPROVAL"
    assert harness.clock.sleeps == []


def test_execution_failure_reports_the_failure_code() -> None:
    api = FakeAgentApi(
        initial_status="APPROVED",
        execution_statuses=("PENDING", "FAILED"),
        failure_code="merchant_declined",
    )
    harness = Harness(api)

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == "FAILED: execution -> FAILED merchant_declined"
    assert outcome.execution_id == EXECUTION_ID
    assert (
        f"execution {EXECUTION_ID}: FAILED after 1 attempt(s), failure_code merchant_declined"
        in harness.lines
    )


def test_execution_timeout() -> None:
    timings = RunnerTimings(execution_timeout_seconds=2.0, execution_poll_seconds=0.5)
    harness = Harness(
        FakeAgentApi(initial_status="APPROVED", execution_statuses=("PENDING",)), timings=timings
    )

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == "FAILED: wait_for_execution -> timeout PENDING"
    assert outcome.execution_id == EXECUTION_ID


def test_missing_scope_is_a_configuration_error() -> None:
    harness = Harness(FakeAgentApi(scopes=("purchase:create", "purchase:read")))

    outcome = harness.run()

    assert outcome.exit_code == EXIT_CONFIGURATION
    assert outcome.failure == (
        "FAILED: self_check -> missing scopes execution:create, execution:read"
    )
    assert harness.api.paths() == ["GET /v1/agents/me"]


def test_rejected_credential_is_a_configuration_error() -> None:
    harness = Harness(FakeAgentApi(failures={"GET /v1/agents/me": (401, "invalid_credential")}))

    outcome = harness.run()

    assert outcome.exit_code == EXIT_CONFIGURATION
    assert outcome.failure == "FAILED: self_check -> 401 invalid_credential"


def test_suspended_agent_is_a_configuration_error() -> None:
    harness = Harness(FakeAgentApi(agent_status="SUSPENDED"))

    outcome = harness.run()

    assert outcome.exit_code == EXIT_CONFIGURATION
    assert outcome.failure == "FAILED: self_check -> agent SUSPENDED"


def test_merchant_not_on_the_allow_list_stops_before_create() -> None:
    harness = Harness(FakeAgentApi(allowed_merchants=("merchant-other",)))

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == "FAILED: list_agent_allowed_merchants -> merchant not allowed"
    assert "allowed merchants: 1; merchant-demo-store is not in the list" in harness.lines
    assert "POST /v1/purchase-requests" not in harness.api.paths()


def test_create_refused_by_the_api_reports_status_and_problem_code() -> None:
    harness = Harness(
        FakeAgentApi(failures={"POST /v1/purchase-requests": (422, "forbidden_field")})
    )

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == "FAILED: create_purchase_request -> 422 forbidden_field"


def test_invalid_draft_is_refused_locally_without_a_create_call() -> None:
    harness = Harness(FakeAgentApi())

    outcome = harness.runner.run({**SCRIPTED_PURCHASE, "amount_minor": 1.0})

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == (
        "FAILED: create_purchase_request -> invalid_arguments fields amount_minor"
    )
    assert "POST /v1/purchase-requests" not in harness.api.paths()


def test_grant_refusal_is_reported() -> None:
    api = FakeAgentApi(
        initial_status="APPROVED",
        failures={
            f"POST /v1/purchase-requests/{REQUEST_ID}/authorization": (
                409,
                "purchase_request_not_approved",
            )
        },
    )
    harness = Harness(api)

    outcome = harness.run()

    assert outcome.exit_code == EXIT_STEP_FAILED
    assert outcome.failure == (
        "FAILED: issue_grant_and_execute -> 409 purchase_request_not_approved"
    )


def test_run_agent_composes_from_the_agent_credential_and_closes_the_client() -> None:
    api = FakeAgentApi(initial_status="APPROVED")
    lines: list[str] = []

    outcome = run_agent(
        BASE_URL,
        Secret(CREDENTIAL),
        lambda _request_id: None,
        SCRIPTED_PURCHASE,
        emit=lines.append,
        client_factory=api.client_factory(),
    )

    assert outcome.exit_code == EXIT_OK
    assert lines[-1] == f"purchase {REQUEST_ID}: SUCCEEDED"


def test_run_agent_refuses_a_credential_that_is_not_an_agent_credential() -> None:
    outcome = run_agent(
        BASE_URL,
        Secret("human.jwt.token"),
        lambda _request_id: None,
        SCRIPTED_PURCHASE,
        emit=lambda _line: None,
    )

    assert outcome.exit_code == EXIT_CONFIGURATION
    assert outcome.failure == (
        "FAILED: configuration -> the agent credential is not an agp_ credential"
    )


@pytest.mark.parametrize("target", [Runner.__init__, run_agent, TrustedToolAdapter.__init__])
def test_runtime_constructors_take_no_human_or_operator_token(
    target: Callable[..., object],
) -> None:
    # ADR-174: the runtime is built from the agent credential (inside the client) and the
    # approval waiter. No parameter can carry a human, simulator or admin token.
    names = set(inspect.signature(target).parameters)
    forbidden = {"human", "human_token", "token", "operator", "approver", "simulator_admin"}
    assert not names & forbidden
    assert not any("human" in name or "admin" in name for name in names)
