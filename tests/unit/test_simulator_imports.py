"""The merchant simulator imports nothing from ``agentpay`` (ARCHITECTURE §4 rule 6, M5-04).

An AST check over every module of ``apps/merchant_simulator``: absolute imports of
``agentpay`` or of another ``apps`` package, relative imports that climb out of the simulator
package, and string-named dynamic imports. The import-linter contract that states the same
rule is added by M5-10; this test holds until then and afterwards as a second line.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SIMULATOR_DIR = REPO_ROOT / "apps" / "merchant_simulator"
SIMULATOR_PACKAGE = "apps.merchant_simulator"


def _forbidden(module: str) -> bool:
    if module == "agentpay" or module.startswith("agentpay."):
        return True
    if module == "apps":
        return True
    if module.startswith("apps."):
        return not (module == SIMULATOR_PACKAGE or module.startswith(SIMULATOR_PACKAGE + "."))
    return False


def violations(source: str, filename: str = "<source>") -> list[str]:
    """Every import in ``source`` that leaves the simulator for ``agentpay`` or another app."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        if isinstance(node, ast.Import):
            found.extend(
                f"{filename}:{node.lineno}: import {alias.name}"
                for alias in node.names
                if _forbidden(alias.name)
            )
        elif isinstance(node, ast.ImportFrom):
            # Modules sit one level inside the package: level 1 is the package itself, and
            # anything higher reaches `apps` or beyond.
            if node.level > 1:
                found.append(f"{filename}:{node.lineno}: relative import above the package")
            elif node.level == 0 and node.module is not None and _forbidden(node.module):
                found.append(f"{filename}:{node.lineno}: from {node.module} import ...")
        elif isinstance(node, ast.Call):
            for argument in node.args:
                if (
                    isinstance(argument, ast.Constant)
                    and isinstance(argument.value, str)
                    and _forbidden(argument.value)
                ):
                    found.append(f"{filename}:{node.lineno}: dynamic import of {argument.value}")
    return found


def _modules() -> list[Path]:
    return sorted(SIMULATOR_DIR.rglob("*.py"))


def test_the_simulator_package_exists_and_has_modules() -> None:
    names = {path.name for path in _modules()}
    assert {"__init__.py", "__main__.py", "app.py", "settings.py", "store.py"} <= names


def test_no_simulator_module_imports_agentpay_or_another_app() -> None:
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
        "import agentpay.domain.money as m",
        "from agentpay import domain",
        "from agentpay.infrastructure.settings import Settings",
        "import apps.api.app",
        "from apps.worker import main",
        "from apps import api",
        "from .. import api",
        "from ..api import app",
        "import importlib\nimportlib.import_module('agentpay.domain')",
        "__import__('agentpay')",
        "def f():\n    from agentpay.domain import grant\n",
    ],
)
def test_the_check_catches_each_kind_of_forbidden_import(source: str) -> None:
    assert violations(source) != []


@pytest.mark.parametrize(
    "source",
    [
        "import psycopg",
        "from fastapi import FastAPI",
        "from apps.merchant_simulator.store import Store",
        "import apps.merchant_simulator.settings",
        "from . import store",
        "from .schema import Database",
        "print('agentpay gateway')",
    ],
)
def test_the_check_allows_the_simulator_s_own_and_third_party_imports(source: str) -> None:
    assert violations(source) == []
