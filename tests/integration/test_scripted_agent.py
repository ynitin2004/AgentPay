"""M8-02b: the deterministic runner end to end (AGENT_RUNTIME §3.1-§3.4; ARCHITECTURE §20.2;
ADR-174, ADR-183).

``run_agent`` runs against the production API builder on a loopback port, a Testcontainers
PostgreSQL, the real merchant simulator process and the real execution worker (ticked on a
background thread). The approval waiter is a harness object holding an approver's human token,
as ``scripts/demo.py`` does; the runtime receives only its ``wait`` method.

Covered: the purchase born ``APPROVED`` (no approval needed, the waiter is never called), the
approval path (the harness approves, the runner then grants and executes), the policy-denied
and human-denied paths (no grant, no execution), and a merchant off the allow-list (no
purchase). In every run the runtime objects and every HTTP request they send carry the agent
credential and never the human token. State is read back from PostgreSQL, and reconciliation
with the simulator effect check runs after each test.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest

from agentpay.agent_runtime import runner as runner_module
from agentpay.agent_runtime.adapter import TrustedToolAdapter
from agentpay.agent_runtime.api_client import AgentApiClient
from agentpay.agent_runtime.runner import (
    EXIT_OK,
    EXIT_STEP_FAILED,
    RunnerTimings,
    RunOutcome,
    run_agent,
)
from agentpay.domain.secret import Secret
from tests.integration.conftest import _isolated_from_local_configuration, app, postgres
from tests.integration.m5_qa_support import (
    AMOUNT,
    MAXIMUM,
    PURCHASES,
    THRESHOLD,
    ApiServer,
    Simulator,
    Worker,
    World,
    api_server,
    build_worker,
    drain_due,
    fake_clock,
    human_token,
    jwt_key_file,
    simulator,
    worker_settings,
    world,
)

__all__ = [
    "_isolated_from_local_configuration",
    "api_server",
    "app",
    "fake_clock",
    "jwt_key_file",
    "postgres",
    "simulator",
    "world",
]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

TIMINGS = RunnerTimings(
    approval_poll_seconds=0.1,
    approval_timeout_seconds=30.0,
    execution_poll_seconds=0.1,
    execution_timeout_seconds=60.0,
)


# ---- the worker, ticking in the background while the runner polls ---------------------------


@pytest.fixture
def worker(
    api_server: ApiServer, jwt_key_file: Path, simulator: Simulator, world: World
) -> Iterator[Worker]:
    built = build_worker(worker_settings(api_server, jwt_key_file, simulator), world.clock)
    drain_due(built, world)
    stop = threading.Event()
    errors: list[BaseException] = []

    def loop() -> None:
        try:
            while not stop.is_set():
                built.tick()
                stop.wait(0.05)
        except BaseException as error:
            errors.append(error)

    thread = threading.Thread(target=loop, name="qa-m8-worker", daemon=True)
    thread.start()
    try:
        yield built
    finally:
        stop.set()
        thread.join(timeout=30)
        built.close()
        assert not thread.is_alive(), "the worker thread did not stop"
        assert errors == [], errors


# ---- the harness side: the human token lives here and only here -----------------------------


@dataclass
class HarnessApproval:
    """``scripts/demo.py``'s ``_OperatorApproval`` shape: holds the approver's token; the
    runtime gets ``wait`` and nothing else."""

    world: World
    token: str
    action: str = "approve"
    calls: list[str] = field(default_factory=list)

    def __repr__(self) -> str:
        return "HarnessApproval(...)"

    def wait(self, request_id: str) -> None:
        self.calls.append(request_id)
        response = self.world.client.post(
            f"{PURCHASES}/{request_id}/{self.action}",
            json={"note": f"QA M8-02b harness {self.action}"},
            headers={
                "Authorization": f"Bearer {self.token}",
                "Idempotency-Key": f"harness-{uuid.uuid4().hex}",
            },
        )
        assert response.status_code == 200, response.text


class RecordingTransport(httpx.BaseTransport):
    """The production transport, recording the ``Authorization`` header of every request."""

    def __init__(self) -> None:
        self._inner = httpx.HTTPTransport(trust_env=False, retries=0)
        self.sent: list[tuple[str, str, str | None]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.sent.append((request.method, request.url.path, request.headers.get("authorization")))
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


@dataclass
class Spy:
    """What ``run_agent`` built: the client's and the runner's constructor arguments and
    the objects themselves."""

    transport: RecordingTransport = field(default_factory=RecordingTransport)
    client_args: list[tuple[Any, ...]] = field(default_factory=list)
    clients: list[AgentApiClient] = field(default_factory=list)
    runner_args: list[tuple[tuple[Any, ...], dict[str, Any]]] = field(default_factory=list)
    runners: list[Any] = field(default_factory=list)

    def client_factory(self, base_url: str, credential: Secret) -> AgentApiClient:
        self.client_args.append((base_url, credential))
        client = AgentApiClient(base_url, credential, transport=self.transport)
        self.clients.append(client)
        return client


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    recorded = Spy()
    real = runner_module.Runner

    class RecordingRunner(real):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            recorded.runner_args.append((args, kwargs))
            recorded.runners.append(self)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(runner_module, "Runner", RecordingRunner)
    return recorded


def _reachable_text(
    root: object, skip: set[int], depth: int = 0, seen: set[int] | None = None
) -> Iterator[str]:
    """Every ``str``/``bytes`` reachable from ``root`` through attributes, slots, mappings and
    sequences, not descending into the objects in ``skip``."""
    seen = set() if seen is None else seen
    if id(root) in seen or id(root) in skip or depth > 8:
        return
    seen.add(id(root))
    if isinstance(root, str):
        yield root
        return
    if isinstance(root, bytes | bytearray):
        yield bytes(root).decode("latin-1")
        return
    if isinstance(root, Secret):
        yield str(root.reveal())
        return
    if isinstance(root, int | float | bool) or root is None:
        return
    children: list[object] = []
    if isinstance(root, Mapping):
        for key, value in root.items():
            children += [key, value]
    elif isinstance(root, list | tuple | set | frozenset):
        children += list(root)
    else:
        children += list(getattr(root, "__dict__", {}).values())
        for cls in type(root).__mro__:
            for name in getattr(cls, "__slots__", ()):
                if hasattr(root, name):
                    children.append(getattr(root, name))
    for child in children:
        yield from _reachable_text(child, skip, depth + 1, seen)


def assert_runtime_never_held_the_human_token(
    spy: Spy, approval: HarnessApproval, world: World
) -> None:
    human = approval.token
    agent_header = f"Bearer {world.agent.secret}"
    # The client was given the API URL and the agent credential, nothing else.
    assert len(spy.client_args) == 1
    base_url, credential = spy.client_args[0]
    assert base_url == world.api.base_url
    assert isinstance(credential, Secret) and credential.reveal() == world.agent.secret
    # The runner was given the adapter, the harness's waiter and plain settings.
    assert len(spy.runner_args) == 1
    args, kwargs = spy.runner_args[0]
    adapter, waiter = args
    assert isinstance(adapter, TrustedToolAdapter)
    assert waiter == approval.wait
    assert set(kwargs) == {"emit", "timings"}
    assert kwargs["timings"] == TIMINGS
    # Nothing reachable from the runtime objects is the human token, the waiter excepted (it
    # is the harness's opaque callable, ADR-174); the agent credential is reachable.
    runner = spy.runners[0]
    skip = {id(waiter), id(approval), id(runner._approval_waiter)}
    texts = list(_reachable_text((runner, adapter, spy.clients[0], kwargs), skip))
    assert not any(human in text for text in texts), "the runtime holds the human token"
    assert any(world.agent.secret in text for text in texts), "the walk missed the credential"
    # Every request the runtime sent carried the agent credential and only that.
    assert spy.transport.sent, "the runtime sent nothing"
    for method, path, authorization in spy.transport.sent:
        assert authorization == agent_header, (method, path)
        assert not path.endswith(("/approve", "/deny")), (method, path)


@dataclass
class Run:
    outcome: RunOutcome
    lines: list[str]


def run_scripted(
    world: World, approval: HarnessApproval, spy: Spy, draft: Mapping[str, object]
) -> Run:
    lines: list[str] = []
    outcome = run_agent(
        world.api.base_url,
        Secret(world.agent.secret),
        approval.wait,
        draft,
        emit=lines.append,
        timings=TIMINGS,
        client_factory=spy.client_factory,
    )
    return Run(outcome, lines)


def scripted_draft(world: World, amount: int, merchant: str | None = None) -> dict[str, object]:
    return {
        "merchant_id": merchant or world.merchant,
        "amount_minor": amount,
        "currency": "INR",
        "purpose": "QA M8-02b scripted purchase (synthetic)",
        "description": None,
    }


@pytest.fixture
def approval(world: World, caplog: pytest.LogCaptureFixture) -> Iterator[HarnessApproval]:
    caplog.set_level(logging.DEBUG)
    harness = HarnessApproval(world, human_token(world.clock, world.approver))
    yield harness
    assert world.agent.secret not in caplog.text
    assert harness.token not in caplog.text


def assert_lines_hold_no_secret(run: Run, world: World, approval: HarnessApproval) -> None:
    text = "\n".join(run.lines) + str(run.outcome)
    assert world.agent.secret not in text
    assert approval.token not in text
    assert "grt_" not in text


def assert_succeeded_once(
    world: World, simulator: Simulator, run: Run, *, approved_by_human: bool
) -> None:
    outcome = run.outcome
    assert outcome.exit_code == EXIT_OK, (outcome, run.lines)
    assert outcome.purchase_status == "SUCCEEDED"
    assert outcome.request_id is not None and outcome.execution_id is not None
    row = world.request_row(outcome.request_id)
    assert row["status"] == "SUCCEEDED"
    assert row["tenant_id"] == world.tenant_id
    assert str(row["agent_id"]) == world.agent.agent_id
    grant = world.grant_row(outcome.request_id)
    assert grant is not None and grant["status"] == "CONSUMED"
    executions = world.executions(outcome.request_id)
    assert [str(e["id"]) for e in executions] == [outcome.execution_id]
    assert executions[0]["status"] == "SUCCEEDED"
    assert world.hold(outcome.request_id)["status"] == "COMMITTED"
    record = simulator.record(outcome.execution_id)
    assert record is not None and record["outcome"] == "SUCCEEDED", record
    assert record["effect_count"] == 1, record
    approvals = world.rows(
        "SELECT outcome FROM agentpay.approvals WHERE purchase_request_id = %s",
        uuid.UUID(outcome.request_id),
    )
    assert approvals == ([{"outcome": "APPROVED"}] if approved_by_human else [])


def assert_nothing_executed(world: World, simulator: Simulator, request_id: str) -> None:
    assert world.grant_row(request_id) is None
    assert world.executions(request_id) == []


# ---- the paths ---------------------------------------------------------------------------------


def test_purchase_under_the_threshold_runs_to_success_without_the_waiter(
    world: World, worker: Worker, simulator: Simulator, approval: HarnessApproval, spy: Spy
) -> None:
    run = run_scripted(world, approval, spy, scripted_draft(world, AMOUNT))
    assert_succeeded_once(world, simulator, run, approved_by_human=False)
    assert approval.calls == []
    assert not any("waiting for human approval" in line for line in run.lines), run.lines
    assert world.request_row(run.outcome.request_id or "")["decision"] == "AUTHORIZE"
    assert_runtime_never_held_the_human_token(spy, approval, world)
    assert_lines_hold_no_secret(run, world, approval)
    world.reconciled(simulator=simulator)


def test_purchase_over_the_threshold_waits_for_the_harness_then_succeeds(
    world: World, worker: Worker, simulator: Simulator, approval: HarnessApproval, spy: Spy
) -> None:
    run = run_scripted(world, approval, spy, scripted_draft(world, THRESHOLD + 1))
    assert_succeeded_once(world, simulator, run, approved_by_human=True)
    assert approval.calls == [run.outcome.request_id]
    row = world.request_row(run.outcome.request_id or "")
    assert row["decision"] == "REQUIRE_HUMAN_APPROVAL"
    assert any("waiting for human approval" in line for line in run.lines), run.lines
    assert_runtime_never_held_the_human_token(spy, approval, world)
    assert_lines_hold_no_secret(run, world, approval)
    world.reconciled(simulator=simulator)


def test_policy_denied_purchase_stops_with_exit_1_and_nothing_is_granted(
    world: World, worker: Worker, simulator: Simulator, approval: HarnessApproval, spy: Spy
) -> None:
    run = run_scripted(world, approval, spy, scripted_draft(world, MAXIMUM + 1))
    outcome = run.outcome
    assert outcome.exit_code == EXIT_STEP_FAILED, (outcome, run.lines)
    assert outcome.failure == "FAILED: decision -> DENIED"
    assert outcome.request_id is not None
    row = world.request_row(outcome.request_id)
    assert (row["status"], row["decision"]) == ("DENIED", "DENY")
    assert approval.calls == []
    assert_nothing_executed(world, simulator, outcome.request_id)
    assert_runtime_never_held_the_human_token(spy, approval, world)
    assert_lines_hold_no_secret(run, world, approval)
    world.reconciled(simulator=simulator)


def test_human_denied_purchase_stops_with_exit_1_and_nothing_is_granted(
    world: World, worker: Worker, simulator: Simulator, approval: HarnessApproval, spy: Spy
) -> None:
    approval.action = "deny"
    run = run_scripted(world, approval, spy, scripted_draft(world, THRESHOLD + 1))
    outcome = run.outcome
    assert outcome.exit_code == EXIT_STEP_FAILED, (outcome, run.lines)
    assert outcome.failure == "FAILED: decision -> DENIED"
    assert outcome.request_id is not None
    assert approval.calls == [outcome.request_id]
    assert world.request_row(outcome.request_id)["status"] == "DENIED"
    approvals = world.rows(
        "SELECT outcome FROM agentpay.approvals WHERE purchase_request_id = %s",
        uuid.UUID(outcome.request_id),
    )
    assert approvals == [{"outcome": "DENIED"}]
    assert_nothing_executed(world, simulator, outcome.request_id)
    assert_runtime_never_held_the_human_token(spy, approval, world)
    assert_lines_hold_no_secret(run, world, approval)
    world.reconciled(simulator=simulator)


def test_merchant_off_the_allow_list_stops_before_any_purchase(
    world: World, worker: Worker, simulator: Simulator, approval: HarnessApproval, spy: Spy
) -> None:
    before = world.one(
        "SELECT count(*) AS n FROM agentpay.purchase_requests WHERE tenant_id = %s",
        world.tenant_id,
    )["n"]
    run = run_scripted(world, approval, spy, scripted_draft(world, AMOUNT, "merchant-not-allowed"))
    assert run.outcome.exit_code == EXIT_STEP_FAILED, (run.outcome, run.lines)
    assert run.outcome.failure == "FAILED: list_agent_allowed_merchants -> merchant not allowed"
    assert run.outcome.request_id is None
    after = world.one(
        "SELECT count(*) AS n FROM agentpay.purchase_requests WHERE tenant_id = %s",
        world.tenant_id,
    )["n"]
    assert after == before
    assert approval.calls == []
    assert not any(path == PURCHASES for method, path, _ in spy.transport.sent if method == "POST")
    assert_runtime_never_held_the_human_token(spy, approval, world)
    assert_lines_hold_no_secret(run, world, approval)
    world.reconciled(simulator=simulator)
