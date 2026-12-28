"""``scripts/export_openapi.py``: the OpenAPI document the web console's client is generated from
(task M7-03), and the drift check CI runs on it."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "export_openapi", REPO_ROOT / "scripts" / "export_openapi.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("export_openapi", module)
    spec.loader.exec_module(module)
    return module


export_openapi = _load_script()


def test_document_lists_the_console_routes_and_is_stable() -> None:
    first = export_openapi.render_openapi()
    second = export_openapi.render_openapi()
    assert first == second
    assert first.endswith("}\n")
    paths = json.loads(first)["paths"]
    for route in (
        "/v1/approvals",
        "/v1/purchase-requests/{request_id}",
        "/v1/purchase-requests/{request_id}/approve",
        "/v1/purchase-requests/{request_id}/deny",
        "/v1/agents/{agent_id}/policies/versions",
        "/v1/executions/{execution_id}",
    ):
        assert route in paths


def test_document_ignores_dotenv_and_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    baseline = export_openapi.render_openapi()
    monkeypatch.setenv("AGENTPAY_MAX_REQUEST_BODY_BYTES", "1024")
    monkeypatch.setenv("AGENTPAY_ENVIRONMENT", "test")
    assert export_openapi.render_openapi() == baseline


def test_write_then_check_passes(tmp_path: Path) -> None:
    output = tmp_path / "openapi.json"
    assert export_openapi.main(["--output", str(output)]) == 0
    assert export_openapi.main(["--output", str(output), "--check"]) == 0


def test_check_fails_on_a_stale_or_missing_file(tmp_path: Path) -> None:
    output = tmp_path / "openapi.json"
    assert export_openapi.main(["--output", str(output), "--check"]) == 1
    output.write_text('{"openapi": "3.1.0", "paths": {}}\n', encoding="utf-8")
    assert export_openapi.main(["--output", str(output), "--check"]) == 1


def test_committed_document_matches_the_api() -> None:
    committed = (REPO_ROOT / "apps" / "web" / "openapi.json").read_text(encoding="utf-8")
    assert committed.replace("\r\n", "\n") == export_openapi.render_openapi()
