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
import importlib.util
import sys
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

    def __init__(self, api: FakeAgentApi, effect_count: int = 1) -> None:
        self.api = api
        self.effect_count = effect_count
        self.tenant_names: list[str] = []
        self.calls: list[tuple[str, str, str]] = []

    def __call__(
        self, base: str, method: str, path: str, token: str, **kwargs: Any
    ) -> dict[str, Any]:
        self.calls.append((method, path, token))
        body: dict[str, Any] = kwargs.get("body") or {}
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


def _arguments(**changes: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "api": "http://127.0.0.1:8080",
        "simulator": "http://127.0.0.1:8090",
        "private_key": Path("unused.pem"),
        "timeout": 1.0,
        "approval": "auto",
        "approval_timeout": 600.0,
        "console_url": "http://127.0.0.1:3000",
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
            _arguments(), SETTINGS, "simulator-admin", agent_runner=_agent_runner(api)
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

    status = demo.run(_arguments(), SETTINGS, "simulator-admin", agent_runner=agent_runner)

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
        demo.run(_arguments(), SETTINGS, "simulator-admin", agent_runner=_agent_runner(api))


def test_missing_human_jwt_settings_is_a_configuration_error() -> None:
    settings = SimpleNamespace(human_jwt_issuer=None, human_jwt_audience=None)

    with pytest.raises(demo.DemoConfigurationError):
        demo.run(_arguments(), settings, "simulator-admin")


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
