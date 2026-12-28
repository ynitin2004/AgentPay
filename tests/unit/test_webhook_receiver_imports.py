"""The reference receiver imports nothing from ``agentpay`` or another app, and only the
standard library (ADR-188; M8-06d).

An AST check over every module of ``apps/webhook_receiver``: absolute imports of ``agentpay``
or of another ``apps`` package, relative imports that climb out of the package, string-named
dynamic imports, and any top-level module outside the standard library. The import-linter
contract that states the first rule is added by M8-06f; this test holds until then and
afterwards as a second line.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
RECEIVER_DIR = REPO_ROOT / "apps" / "webhook_receiver"
RECEIVER_PACKAGE = "apps.webhook_receiver"


def _own(module: str) -> bool:
    return module == RECEIVER_PACKAGE or module.startswith(RECEIVER_PACKAGE + ".")


def _forbidden(module: str) -> bool:
    if _own(module):
        return False
    top = module.split(".")[0]
    if top in ("agentpay", "apps"):
        return True
    return top not in sys.stdlib_module_names


def _is_import_call(node: ast.Call) -> bool:
    """``__import__(...)``, ``import_module(...)`` or ``importlib.import_module(...)``."""
    if isinstance(node.func, ast.Name):
        return node.func.id in ("__import__", "import_module")
    return isinstance(node.func, ast.Attribute) and node.func.attr == "import_module"


def violations(source: str, filename: str = "<source>") -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        if isinstance(node, ast.Import):
            found.extend(
                f"{filename}:{node.lineno}: import {alias.name}"
                for alias in node.names
                if _forbidden(alias.name)
            )
        elif isinstance(node, ast.ImportFrom):
            if node.level > 1:
                found.append(f"{filename}:{node.lineno}: relative import above the package")
            elif node.level == 0 and node.module is not None and _forbidden(node.module):
                found.append(f"{filename}:{node.lineno}: from {node.module} import ...")
        elif isinstance(node, ast.Call) and _is_import_call(node):
            for argument in node.args:
                if (
                    isinstance(argument, ast.Constant)
                    and isinstance(argument.value, str)
                    and argument.value.split(".")[0] in ("agentpay", "apps")
                    and not _own(argument.value)
                ):
                    found.append(f"{filename}:{node.lineno}: dynamic import of {argument.value}")
    return found


def _modules() -> list[Path]:
    return sorted(RECEIVER_DIR.rglob("*.py"))


def test_the_receiver_package_exists_and_has_modules() -> None:
    assert {path.name for path in _modules()} >= {"__init__.py", "__main__.py", "app.py"}


def test_no_receiver_module_imports_agentpay_another_app_or_a_third_party() -> None:
    found = [
        violation
        for path in _modules()
        for violation in violations(
            path.read_text(encoding="utf-8"), str(path.relative_to(REPO_ROOT))
        )
    ]
    assert found == []


@pytest.mark.parametrize(
    "source",
    [
        "import agentpay",
        "from agentpay.events import webhooks",
        "from agentpay.domain.secret import Secret",
        "import apps.api.app",
        "from apps.worker import main",
        "from apps import api",
        "from .. import api",
        "import importlib\nimportlib.import_module('agentpay.events.webhooks')",
        "__import__('agentpay')",
        "from importlib import import_module\nimport_module('apps.api')",
        "def f():\n    from agentpay.events import webhooks\n",
        "import httpx",
        "from fastapi import FastAPI",
        "import cryptography",
    ],
)
def test_the_check_catches_each_kind_of_forbidden_import(source: str) -> None:
    assert violations(source) != []


@pytest.mark.parametrize(
    "source",
    [
        "import hmac",
        "from http.server import ThreadingHTTPServer",
        "from apps.webhook_receiver.app import create_server",
        "from . import app",
        "print('agentpay')",
    ],
)
def test_the_check_allows_the_standard_library_and_the_package_itself(source: str) -> None:
    assert violations(source) == []
