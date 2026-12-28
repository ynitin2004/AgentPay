"""``scripts/demo.py`` re-runs on one database (M6-15 live Compose finding): one tenant per human
(ADR-059) made the second run's ``grant-role`` fail while every run reused one operator subject.
Each run now bootstraps its own synthetic human. The full run against the Compose stack is
``make demo``."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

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
        print("human-token")
        return 0


def _fake_call(tenant_names: list[str]) -> Any:
    def call(base: str, method: str, path: str, _token: str, **kwargs: Any) -> dict[str, Any]:
        body: dict[str, Any] = kwargs.get("body") or {}
        if path == "/v1/tenants":
            tenant_names.append(body["name"])
            return {"tenant_id": "t-1"}
        if path == "/v1/agents":
            return {"agent_id": "a-1", "credential": {"secret": "agent-secret"}}
        if path.endswith("/policies"):
            return {"version": 1}
        if path == "/v1/purchase-requests":
            return {"request_id": "r-1", "status": "APPROVED", "reason_codes": []}
        if path.endswith("/authorization"):
            return {"grant_id": "g-1", "grant_token": "gt", "status": "ACTIVE", "expires_at": "x"}
        if path.endswith("/execute"):
            return {"execution_id": "e-1", "status": "PENDING"}
        if path == "/v1/executions/e-1" and method == "GET" and base.endswith(":8080"):
            return {"status": "SUCCEEDED", "attempt_count": 1, "failure_code": None}
        if path == "/v1/executions/e-1":
            return {"outcome": "SUCCEEDED", "effect_count": 1, "request_count": 1}
        if path == "/v1/purchase-requests/r-1":
            return {"status": "SUCCEEDED"}
        return {}

    return call


def test_each_run_bootstraps_and_uses_its_own_operator(monkeypatch: pytest.MonkeyPatch) -> None:
    admin, dev_jwt = _Admin(), _DevJwt()
    tenant_names: list[str] = []
    monkeypatch.setattr(demo, "_load", lambda name: admin if name == "agentpay_admin" else dev_jwt)
    monkeypatch.setattr(demo, "_call", _fake_call(tenant_names))
    settings = SimpleNamespace(human_jwt_issuer="local-demo", human_jwt_audience="agentpay")
    arguments = argparse.Namespace(
        api="http://127.0.0.1:8080",
        simulator="http://127.0.0.1:8090",
        private_key=Path("unused.pem"),
        timeout=1.0,
    )

    demo.run(arguments, settings, "simulator-admin")
    demo.run(arguments, settings, "simulator-admin")

    def subject_of(argv: list[str]) -> str:
        return argv[argv.index("--subject") + 1]

    platform = [subject_of(c) for c in admin.calls if c[0] == "set-platform-admin"]
    roles = [subject_of(c) for c in admin.calls if c[0] == "grant-role"]
    assert len(platform) == 2 and platform[0] != platform[1]
    assert dev_jwt.subjects == platform
    # Both roles of each run go to that run's operator, never to an earlier run's.
    assert roles == [platform[0], platform[0], platform[1], platform[1]]
    assert len(set(tenant_names)) == 2
