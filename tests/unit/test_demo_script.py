"""``scripts/demo.py``, the ``make demo`` harness (M5-10, M6-15, M8-02b).

- Re-runs on one database (M6-15 live Compose finding): one tenant per human (ADR-059) made the
  second run's ``grant-role`` fail while every run reused one operator subject. Each run now
  bootstraps its own synthetic human.
- The split (ARCHITECTURE §20.2, ADR-174, ADR-183): the harness seeds, approves and checks the
  simulator; every agent step runs in ``agentpay.agent_runtime.runner``, which is never given
  the human token.

The runtime runs for real here against ``FakeAgentApi`` on a mock transport; the harness's own
human and simulator calls go through a fake ``_call``. The full run against the Compose stack is
``make demo``.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from agentpay.agent_runtime import runner as runner_module
from agentpay.agent_runtime.runner import EXIT_CONFIGURATION, EXIT_OK, EXIT_STEP_FAILED, run_agent
from agentpay.domain.secret import Secret
from tests.unit.agent_api_fake import CREDENTIAL, EXECUTION_ID, HUMAN_TOKEN, FakeAgentApi

REPO_ROOT = Path(__file__).resolve().parents[2]
WEBHOOK_SECRET = "whsec_" + "W" * 43


def _load_script() -> ModuleType:
    path = REPO_ROOT / "scripts" / "demo.py"
    spec = importlib.util.spec_from_file_location("demo", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve the module through sys.modules.
    sys.modules.setdefault("demo", module)
    spec.loader.exec_module(module)
    return module


demo = _load_script()


def test_two_runs_create_distinct_operators_and_tenants() -> None:
    first, second = demo.new_run(), demo.new_run()

    assert first.operator_subject != second.operator_subject
    assert first.tenant_name != second.tenant_name
    for run in (first, second):
        assert run.operator_subject.startswith(f"{demo.OPERATOR_SUBJECT_PREFIX}-")
        assert run.tenant_name.startswith("demo-")
        # One slug names both, so a run's tenant can be matched to its operator.
        assert run.operator_subject.removeprefix(demo.OPERATOR_SUBJECT_PREFIX) == (
            run.tenant_name.removeprefix("demo")
        )


class _Admin:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def main(self, argv: list[str]) -> int:
        self.calls.append(argv)
        return 0


class _DevJwt:
    def __init__(self) -> None:
        self.subjects: list[str] = []

    def mint(self, _settings: object, _key: Path, subject: str, _ttl: int) -> int:
        self.subjects.append(subject)
        print(HUMAN_TOKEN)
        return 0


class _HumanSide:
    """The harness's own calls: human (seed, approve) and simulator admin."""

    def __init__(
        self,
        api: FakeAgentApi,
        effect_count: int = 1,
        *,
        stored_purchase_changes: dict[str, Any] | None = None,
        endpoint_secret: str | None = WEBHOOK_SECRET,
    ) -> None:
        self.api = api
        self.effect_count = effect_count
        self.stored_purchase_changes = stored_purchase_changes or {}
        self.endpoint_secret = endpoint_secret
        self.tenant_names: list[str] = []
        self.calls: list[tuple[str, str, str]] = []
        self.webhook_bodies: list[dict[str, Any]] = []

    def _stored_purchase(self) -> dict[str, Any]:
        """What the API would return for the request: the body the runtime created, then any
        test-supplied difference."""
        (created,) = [
            json.loads(r.content)
            for r in self.api.requests
            if r.method == "POST" and r.url.path == "/v1/purchase-requests"
        ]
        return {**created, **self.stored_purchase_changes}

    def __call__(
        self, base: str, method: str, path: str, token: str, **kwargs: Any
    ) -> dict[str, Any]:
        self.calls.append((method, path, token))
        body: dict[str, Any] = kwargs.get("body") or {}
        if path == "/v1/webhook-endpoints":
            assert token == HUMAN_TOKEN
            assert kwargs.get("idempotency_key") is None  # §21.2: refused on this route
            self.webhook_bodies.append(body)
            endpoint = {
                "webhook_endpoint_id": "w-1",
                "url": body["url"],
                "event_types": sorted(body["event_types"]),
                "status": "ACTIVE",
            }
            if self.endpoint_secret is not None:
                endpoint["secret"] = self.endpoint_secret
            return endpoint
        if method == "GET" and path.startswith("/v1/purchase-requests/"):
            assert token == HUMAN_TOKEN
            return self._stored_purchase()
        if path.endswith("/deny"):
            assert token == HUMAN_TOKEN
            self.api.deny()
            return {"status": "DENIED"}
        if path == "/v1/tenants":
            self.tenant_names.append(body["name"])
            return {"tenant_id": "t-1"}
        if path == "/v1/agents":
            return {"agent_id": "a-1", "credential": {"secret": CREDENTIAL}}
        if path.endswith("/policies"):
            return {"version": 1}
        if path.endswith("/approve"):
            assert token == HUMAN_TOKEN
            self.api.approve()
            return {"status": "APPROVED"}
        if path.startswith("/v1/admin/scenarios/"):
            return {}
        if path == f"/v1/executions/{EXECUTION_ID}":
            return {"outcome": "SUCCEEDED", "effect_count": self.effect_count, "request_count": 1}
        raise AssertionError(f"unexpected harness call {method} {path}")

    def approvals(self) -> list[str]:
        return [path for _, path, _ in self.calls if path.endswith("/approve")]

    def denials(self) -> list[str]:
        return [path for _, path, _ in self.calls if path.endswith("/deny")]


class FakeReceiver:
    """The receiver's admin side. The first snapshot (the baseline) shows ``before``; every
    later one shows ``before`` plus ``after``."""

    def __init__(
        self,
        before: tuple[Any, ...] = (),
        after: tuple[Any, ...] | None = None,
        rejected: int = 0,
    ) -> None:
        if after is None:
            types = [*sorted(demo.REQUIRED_WEBHOOK_TYPES), "purchase_request.approved"]
            after = tuple(_delivery(event_type) for event_type in types)
        self.before = before
        self.after = after
        self.rejected = rejected
        self.installed: list[str] = []
        self.snapshots = 0

    def install_secret(self, secret: Secret) -> None:
        assert isinstance(secret, Secret)
        value = secret.reveal()
        assert isinstance(value, str)
        self.installed.append(value)

    def snapshot(self) -> Any:
        self.snapshots += 1
        if self.snapshots == 1:
            return demo.ReceiverSnapshot(self.before, 0)
        return demo.ReceiverSnapshot(self.before + self.after, self.rejected)


_event_counter = iter(range(1, 1_000_000))


def _delivery(event_type: str, event_id: str | None = None) -> Any:
    return demo.VerifiedDelivery(
        event_id or f"00000000-0000-7000-8000-{next(_event_counter):012d}", event_type
    )


def _arguments(**changes: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "api": "http://127.0.0.1:8080",
        "simulator": "http://127.0.0.1:8090",
        "private_key": Path("unused.pem"),
        "timeout": 1.0,
        "approval": "auto",
        "approval_timeout": 600.0,
        "console_url": "http://127.0.0.1:3000",
        "webhook_timeout": 5.0,
    }
    values.update(changes)
    return argparse.Namespace(**values)


SETTINGS = SimpleNamespace(human_jwt_issuer="local-demo", human_jwt_audience="agentpay")


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[_Admin, _DevJwt]]:
    admin, dev_jwt = _Admin(), _DevJwt()
    monkeypatch.setattr(demo, "_load", lambda name: admin if name == "agentpay_admin" else dev_jwt)
    yield admin, dev_jwt


def _agent_runner(api: FakeAgentApi) -> Callable[..., Any]:
    def run(*args: Any, **kwargs: Any) -> Any:
        return run_agent(*args, **kwargs, client_factory=api.client_factory())

    return run


def test_each_run_bootstraps_and_uses_its_own_operator(
    monkeypatch: pytest.MonkeyPatch, harness: tuple[_Admin, _DevJwt]
) -> None:
    admin, dev_jwt = harness
    tenant_names: list[str] = []
    for _ in range(2):
        api = FakeAgentApi()
        human_side = _HumanSide(api)
        monkeypatch.setattr(demo, "_call", human_side)
        status = demo.run(
            _arguments(),
            SETTINGS,
            "simulator-admin",
            receiver=FakeReceiver(),
            agent_runner=_agent_runner(api),
        )
        assert status == EXIT_OK
        tenant_names += human_side.tenant_names

    def subject_of(argv: list[str]) -> str:
        return argv[argv.index("--subject") + 1]

    platform = [subject_of(c) for c in admin.calls if c[0] == "set-platform-admin"]
    roles = [subject_of(c) for c in admin.calls if c[0] == "grant-role"]
    assert len(platform) == 2 and platform[0] != platform[1]
    assert dev_jwt.subjects == platform
    # Both roles of each run go to that run's operator, never to an earlier run's.
    assert roles == [platform[0], platform[0], platform[1], platform[1]]
    assert len(set(tenant_names)) == 2


def _strings_reachable_from(root: object, *, skip: set[int]) -> Iterator[str]:
    """Every ``str``/``bytes`` (and revealed ``Secret``) reachable through attributes and
    containers, so a token stored anywhere in the runtime's object graph is found."""
    seen: set[int] = set()
    stack = [root]
    while stack:
        item = stack.pop()
        if id(item) in seen or id(item) in skip:
            continue
        seen.add(id(item))
        if isinstance(item, str):
            yield item
        elif isinstance(item, bytes):
            yield item.decode("utf-8", "replace")
        elif isinstance(item, Secret):
            stack.append(item.reveal())
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list | tuple | set | frozenset):
            stack.extend(item)
        elif isinstance(item, type | ModuleType) or (
            callable(item) and not hasattr(item, "__dict__")
        ):
            continue
        else:
            for name in getattr(type(item), "__slots__", ()):
                if hasattr(item, name):
                    stack.append(getattr(item, name))
            stack.extend(getattr(item, "__dict__", {}).values())


def test_the_runtime_is_never_given_the_human_token(
    monkeypatch: pytest.MonkeyPatch, harness: tuple[_Admin, _DevJwt]
) -> None:
    api = FakeAgentApi(initial_status="PENDING_APPROVAL")
    human_side = _HumanSide(api)
    monkeypatch.setattr(demo, "_call", human_side)
    constructed: list[tuple[tuple[Any, ...], dict[str, Any], object]] = []
    real_init = runner_module.Runner.__init__

    def recording_init(self: Any, *args: Any, **kwargs: Any) -> None:
        constructed.append((args, kwargs, self))
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(runner_module.Runner, "__init__", recording_init)
    outer: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def agent_runner(*args: Any, **kwargs: Any) -> Any:
        outer.append((args, kwargs))
        return run_agent(*args, **kwargs, client_factory=api.client_factory())

    status = demo.run(
        _arguments(),
        SETTINGS,
        "simulator-admin",
        receiver=FakeReceiver(),
        agent_runner=agent_runner,
    )

    assert status == EXIT_OK
    # The operator approved, through the harness, with the human token.
    assert len(human_side.approvals()) == 1
    # What the harness handed the runtime: base URL, the agent credential as a Secret, the
    # waiter callable, the scripted draft. No argument is or contains the human token.
    ((args, kwargs),) = outer
    assert args[0] == "http://127.0.0.1:8080"
    assert isinstance(args[1], Secret) and args[1].reveal() == CREDENTIAL
    assert callable(args[2])
    for value in [*args, *kwargs.values()]:
        assert not (isinstance(value, str) and HUMAN_TOKEN in value)
    # The runner object, its adapter and its client hold no copy of the human token. The waiter
    # is the harness's callable (ADR-174): the runtime only calls it, so it is not walked.
    ((runner_args, _runner_kwargs, runner),) = constructed
    waiter = runner_args[1]
    strings = list(_strings_reachable_from(runner, skip={id(waiter)}))
    assert CREDENTIAL in strings  # the walk reaches the client's credential
    assert not any(HUMAN_TOKEN in text for text in strings)
    # Every request the runtime sent carried the agent credential, never the human token.
    assert api.requests
    for request in api.requests:
        assert request.headers["Authorization"] == f"Bearer {CREDENTIAL}"
        assert not request.url.path.endswith("/approve")


def test_console_approval_approves_nothing_and_times_out_with_exit_1(
    monkeypatch: pytest.MonkeyPatch,
    harness: tuple[_Admin, _DevJwt],
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = FakeAgentApi(initial_status="PENDING_APPROVAL")
    human_side = _HumanSide(api)
    monkeypatch.setattr(demo, "_call", human_side)

    status = demo.run(
        _arguments(approval="console", approval_timeout=0.2),
        SETTINGS,
        "simulator-admin",
        receiver=FakeReceiver(),
        agent_runner=_agent_runner(api),
    )

    out, err = capsys.readouterr()
    assert status == EXIT_STEP_FAILED
    assert human_side.approvals() == []
    assert api.status == "PENDING_APPROVAL"
    assert "http://127.0.0.1:3000/purchases/" in out
    assert "the harness approves nothing" in out
    assert err.strip() == "demo: FAILED: approval -> timeout PENDING_APPROVAL"


def test_simulator_record_without_exactly_one_effect_fails(
    monkeypatch: pytest.MonkeyPatch, harness: tuple[_Admin, _DevJwt]
) -> None:
    api = FakeAgentApi(initial_status="APPROVED")
    monkeypatch.setattr(demo, "_call", _HumanSide(api, effect_count=2))

    with pytest.raises(demo.DemoError, match="exactly one effect"):
        demo.run(
            _arguments(),
            SETTINGS,
            "simulator-admin",
            receiver=FakeReceiver(),
            agent_runner=_agent_runner(api),
        )


def test_missing_human_jwt_settings_is_a_configuration_error() -> None:
    settings = SimpleNamespace(human_jwt_issuer=None, human_jwt_audience=None)

    with pytest.raises(demo.DemoConfigurationError):
        demo.run(_arguments(), settings, "simulator-admin", receiver=FakeReceiver())


ARGV = [
    "--api",
    "http://127.0.0.1:8080",
    "--simulator",
    "http://127.0.0.1:8090",
    "--private-key",
    "unused.pem",
]


def test_main_exits_2_without_the_simulator_admin_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo, "Settings", lambda: SimpleNamespace(environment="local"))
    monkeypatch.delenv("SIMULATOR_ADMIN_TOKEN", raising=False)

    assert demo.main(ARGV) == EXIT_CONFIGURATION


def test_main_exits_2_when_hosted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo, "Settings", lambda: SimpleNamespace(environment="hosted"))
    monkeypatch.setenv("SIMULATOR_ADMIN_TOKEN", "simulator-admin")

    assert demo.main(ARGV) == EXIT_CONFIGURATION


def test_main_exits_2_on_a_configuration_error_from_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        demo,
        "Settings",
        lambda: SimpleNamespace(
            environment="local", human_jwt_issuer=None, human_jwt_audience=None
        ),
    )
    monkeypatch.setenv("SIMULATOR_ADMIN_TOKEN", "simulator-admin")

    assert demo.main(ARGV) == EXIT_CONFIGURATION


@pytest.mark.parametrize(
    "extra", [["--approval", "maybe"], ["--approval-timeout", "0"], ["--console-url", "file:/x"]]
)
def test_main_bad_arguments_exit_2(extra: list[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        demo.main([*ARGV, *extra])

    assert exited.value.code == 2


# --- M8-06f: signed webhooks at the end of the run ---------------------------------------------


def test_run_registers_an_endpoint_installs_the_secret_and_prints_verified_types(
    monkeypatch: pytest.MonkeyPatch,
    harness: tuple[_Admin, _DevJwt],
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = FakeAgentApi(initial_status="PENDING_APPROVAL")
    human_side = _HumanSide(api)
    monkeypatch.setattr(demo, "_call", human_side)
    receiver = FakeReceiver()

    status = demo.run(
        _arguments(),
        SETTINGS,
        "simulator-admin",
        receiver=receiver,
        agent_runner=_agent_runner(api),
    )

    out, err = capsys.readouterr()
    assert status == EXIT_OK
    ((body,),) = [human_side.webhook_bodies]
    assert body == {"url": demo.RECEIVER_URL, "event_types": demo.WEBHOOK_EVENT_TYPES}
    assert sorted(body["event_types"]) == body["event_types"] and len(body["event_types"]) == 10
    # The endpoint exists and the receiver holds the secret before the agent creates anything.
    paths = [path for _, path, _ in human_side.calls]
    assert paths.index("/v1/webhook-endpoints") < paths.index(f"/v1/executions/{EXECUTION_ID}")
    assert api.requests and receiver.installed == [WEBHOOK_SECRET]
    for event_type in [*demo.REQUIRED_WEBHOOK_TYPES, "purchase_request.approved"]:
        assert f"demo: webhook verified: {event_type} " in out
    assert WEBHOOK_SECRET not in out + err
    # The runtime never saw the webhook secret either.
    for request in api.requests:
        assert WEBHOOK_SECRET not in request.content.decode() + str(request.headers)


def test_a_201_without_a_secret_fails_before_the_purchase(
    monkeypatch: pytest.MonkeyPatch, harness: tuple[_Admin, _DevJwt]
) -> None:
    api = FakeAgentApi(initial_status="APPROVED")
    monkeypatch.setattr(demo, "_call", _HumanSide(api, endpoint_secret=None))
    receiver = FakeReceiver()

    with pytest.raises(demo.DemoError, match="without a whsec_ secret"):
        demo.run(
            _arguments(),
            SETTINGS,
            "simulator-admin",
            receiver=receiver,
            agent_runner=_agent_runner(api),
        )
    assert receiver.installed == [] and api.requests == []


def test_missing_webhook_types_fail_the_run_after_the_timeout(
    monkeypatch: pytest.MonkeyPatch, harness: tuple[_Admin, _DevJwt]
) -> None:
    api = FakeAgentApi(initial_status="APPROVED")
    monkeypatch.setattr(demo, "_call", _HumanSide(api))
    receiver = FakeReceiver(after=(_delivery("purchase_request.created"),), rejected=2)
    monkeypatch.setattr(demo, "WEBHOOK_POLL_SECONDS", 0.01)

    with pytest.raises(demo.DemoError) as failure:
        demo.run(
            _arguments(webhook_timeout=0.05),
            SETTINGS,
            "simulator-admin",
            receiver=receiver,
            agent_runner=_agent_runner(api),
        )

    message = str(failure.value)
    assert "verified: purchase_request.created" in message
    assert "missing: execution.succeeded, grant.issued" in message
    assert "rejected deliveries: 2" in message


def test_deliveries_verified_before_the_install_do_not_count() -> None:
    old = tuple(_delivery(t) for t in demo.REQUIRED_WEBHOOK_TYPES)
    receiver = FakeReceiver(before=old, after=())
    baseline = receiver.snapshot()
    ticks = iter([0.0, 0.0, 10.0])

    with pytest.raises(demo.DemoError, match="verified: none"):
        demo.await_verified_webhooks(
            receiver, baseline, 5.0, clock=lambda: next(ticks), sleep=lambda _: None
        )


def test_webhooks_arriving_on_a_later_poll_are_accepted() -> None:
    created = _delivery("purchase_request.created")
    rest = (_delivery("grant.issued"), _delivery("execution.succeeded"))

    class Arriving(FakeReceiver):
        def snapshot(self) -> Any:
            self.snapshots += 1
            if self.snapshots < 3:
                return demo.ReceiverSnapshot((created,), 0)
            return demo.ReceiverSnapshot((created, *rest), 0)

    receiver = Arriving(after=())
    sleeps: list[float] = []

    fresh = demo.await_verified_webhooks(
        receiver, demo.ReceiverSnapshot((), 0), 30.0, clock=lambda: 0.0, sleep=sleeps.append
    )

    assert [d.event_type for d in fresh] == [
        "purchase_request.created",
        "grant.issued",
        "execution.succeeded",
    ]
    assert sleeps == [demo.WEBHOOK_POLL_SECONDS, demo.WEBHOOK_POLL_SECONDS]


def test_main_bad_webhook_timeout_exits_2() -> None:
    with pytest.raises(SystemExit) as exited:
        demo.main([*ARGV, "--webhook-timeout", "0"])

    assert exited.value.code == 2


# --- the exec'd admin client against the real reference receiver -------------------------------

RECEIVER_TOKEN = "receiver-admin-token-for-tests"  # noqa: S105 - synthetic


@pytest.fixture
def live_receiver() -> Iterator[int]:
    from apps.webhook_receiver.app import ReceiverConfig, create_server

    server = create_server(ReceiverConfig(bind="127.0.0.1", port=0, admin_token=RECEIVER_TOKEN))
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


def _local_admin(port: int, **environ: str) -> Any:
    # The same client program the harness runs inside the container, here with this
    # interpreter and the receiver's settings in the child's environment.
    return demo.ComposeExecReceiverAdmin(
        (sys.executable, "-I", "-c", demo.RECEIVER_ADMIN_CLIENT),
        environ={
            **os.environ,
            "WEBHOOK_RECEIVER_PORT": str(port),
            "WEBHOOK_RECEIVER_ADMIN_TOKEN": RECEIVER_TOKEN,
            **environ,
        },
    )


def _post_signed(port: int, secret: str, event_type: str, event_id: str) -> int:
    body = json.dumps({"event_id": event_id, "event_type": event_type}).encode()
    timestamp = str(int(time.time()))
    signature = hmac.new(
        secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/webhooks",
        data=body,
        method="POST",
        headers={
            "AgentPay-Webhook-Id": event_id,
            "AgentPay-Webhook-Timestamp": timestamp,
            "AgentPay-Signature": f"v1={signature}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310 - loopback test server
            return int(response.status)
    except urllib.error.HTTPError as error:
        return int(error.code)


def test_admin_client_installs_the_secret_over_stdin_and_lists_verified_deliveries(
    live_receiver: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    port = live_receiver
    seen: list[tuple[list[str], str]] = []
    real_run = demo.subprocess.run

    def recording_run(args: list[str], **kwargs: Any) -> Any:
        seen.append((list(args), kwargs["input"]))
        return real_run(args, **kwargs)

    monkeypatch.setattr(demo.subprocess, "run", recording_run)
    admin = _local_admin(port)
    event_id = "01941330-2222-7a1b-9c05-2e8f6b3a1d90"

    assert _post_signed(port, WEBHOOK_SECRET, "grant.issued", event_id) == 400  # no secret yet
    admin.install_secret(Secret(WEBHOOK_SECRET))
    assert _post_signed(port, WEBHOOK_SECRET, "grant.issued", event_id) == 200
    assert _post_signed(port, "whsec_" + "X" * 43, "execution.succeeded", event_id) == 400
    snapshot = admin.snapshot()

    assert snapshot.accepted == (demo.VerifiedDelivery(event_id, "grant.issued"),)
    assert snapshot.rejected_count == 2
    # The secret travelled on stdin only; no argument list carried it or the admin token.
    assert WEBHOOK_SECRET in seen[0][1]
    for args, _ in seen:
        assert not any(WEBHOOK_SECRET in a or RECEIVER_TOKEN in a for a in args)
    assert repr(admin) == "ComposeExecReceiverAdmin(...)"


def test_admin_client_with_the_wrong_token_fails_the_step(live_receiver: int) -> None:
    wrong = {"WEBHOOK_RECEIVER_ADMIN_TOKEN": "not-the-receiver-token"}
    admin = _local_admin(live_receiver, **wrong)

    with pytest.raises(demo.DemoError, match=r"PUT /secrets -> 401, expected 204"):
        admin.install_secret(Secret(WEBHOOK_SECRET))


def test_exec_failure_names_the_step_without_the_secret() -> None:
    admin = demo.ComposeExecReceiverAdmin(
        (
            sys.executable,
            "-I",
            "-c",
            "import sys; sys.stderr.write('service not running'); sys.exit(1)",
        )
    )

    with pytest.raises(demo.DemoError) as failure:
        admin.install_secret(Secret(WEBHOOK_SECRET))

    assert str(failure.value) == "receiver PUT /secrets -> exec exit 1: service not running"


def test_unreachable_receiver_is_reported_by_exception_class() -> None:
    with socket_port() as port:  # nothing listens on it
        admin = _local_admin(port)
        with pytest.raises(demo.DemoError, match=r"GET /deliveries -> unreachable \(URLError\)"):
            admin.snapshot()


class socket_port:
    """A loopback port that was free a moment ago."""

    def __enter__(self) -> int:
        import socket

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return int(probe.getsockname()[1])

    def __exit__(self, *_: object) -> None:
        return None


# --- security review L4: LLM-mode auto-approval checks the confirmed draft -----------------------


def _llm_agent(api: FakeAgentApi) -> Any:
    from agentpay.agent_runtime.llm_mode import Conversation
    from agentpay.agent_runtime.llm_provider import LlmConfig, OpenAICompatibleProvider
    from tests.unit.llm_fakes import FakeProvider, full_draft_reply, make_config

    fake = FakeProvider()
    fake.queue(full_draft_reply())

    def provider_factory(config: LlmConfig) -> OpenAICompatibleProvider:
        return OpenAICompatibleProvider(config, transport=fake.transport())

    return demo._LlmAgent(
        make_config(),
        "buy 2 GPU hours from cloudco for 1500 rupees",
        Conversation(ask=lambda _prompt: None, interactive=False, assume_yes=True),
        client_factory=api.client_factory(),
        provider_factory=provider_factory,
    )


LLM_MERCHANTS = ("merchant-demo-store", "merchant-cloudco-demo")


def test_llm_mode_approves_a_request_that_matches_the_confirmed_draft(
    monkeypatch: pytest.MonkeyPatch,
    harness: tuple[_Admin, _DevJwt],
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = FakeAgentApi(initial_status="PENDING_APPROVAL", allowed_merchants=LLM_MERCHANTS)
    human_side = _HumanSide(api)
    monkeypatch.setattr(demo, "_call", human_side)
    agent = _llm_agent(api)

    status = demo.run(
        _arguments(), SETTINGS, "simulator-admin", receiver=FakeReceiver(), agent_runner=agent
    )

    assert status == EXIT_OK
    assert agent.confirmed == demo.ConfirmedPurchase("merchant-cloudco-demo", 150000, "INR")
    assert len(human_side.approvals()) == 1 and human_side.denials() == []
    assert "matches the confirmed draft" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("changes", "fields"),
    [
        ({"amount_minor": 150001}, "amount_minor"),
        ({"merchant_id": "merchant-demo-store"}, "merchant_id"),
        ({"currency": "USD", "amount_minor": True}, "amount_minor, currency"),
    ],
)
def test_llm_mode_denies_a_request_that_differs_from_the_confirmed_draft(
    monkeypatch: pytest.MonkeyPatch,
    harness: tuple[_Admin, _DevJwt],
    capsys: pytest.CaptureFixture[str],
    changes: dict[str, Any],
    fields: str,
) -> None:
    api = FakeAgentApi(initial_status="PENDING_APPROVAL", allowed_merchants=LLM_MERCHANTS)
    human_side = _HumanSide(api, stored_purchase_changes=changes)
    monkeypatch.setattr(demo, "_call", human_side)
    receiver = FakeReceiver()

    with pytest.raises(demo.DemoError) as failure:
        demo.run(
            _arguments(),
            SETTINGS,
            "simulator-admin",
            receiver=receiver,
            agent_runner=_llm_agent(api),
        )

    assert str(failure.value) == (
        f"approval -> the purchase request differs from the confirmed draft in {fields}; "
        "the harness denied it and approved nothing"
    )
    assert human_side.approvals() == []
    assert len(human_side.denials()) == 1
    assert api.status == "DENIED"
    assert f"differs from the confirmed draft in {fields}" in capsys.readouterr().out
    # Nothing past the approval ran: no simulator check, no webhook wait.
    assert receiver.snapshots == 1


def test_llm_mode_without_a_confirmed_draft_approves_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    human_side = _HumanSide(FakeAgentApi(initial_status="PENDING_APPROVAL"))
    monkeypatch.setattr(demo, "_call", human_side)
    approval = demo._OperatorApproval("http://127.0.0.1:8080", HUMAN_TOKEN, lambda: None)

    approval.wait("r-1")

    assert approval.mismatch == "no confirmed draft"
    assert human_side.approvals() == [] and len(human_side.denials()) == 1


def test_confirmed_purchase_refuses_a_malformed_draft() -> None:
    assert (
        demo.confirmed_purchase({"merchant_id": "m", "amount_minor": "1", "currency": "INR"})
        is None
    )
    assert (
        demo.confirmed_purchase({"merchant_id": "m", "amount_minor": True, "currency": "INR"})
        is None
    )
    assert demo.confirmed_purchase({"merchant_id": "m", "amount_minor": 1, "currency": "inr"}) == (
        demo.ConfirmedPurchase("m", 1, "INR")
    )
