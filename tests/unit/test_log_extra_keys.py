"""No ``extra={...}`` literal in ``packages/``, ``apps/`` or ``scripts/`` uses a key that
``logging.LogRecord`` already owns: ``Logger.makeRecord`` raises ``KeyError`` for those, so the
log call crashes the caller as soon as its level is enabled (the M6-15 publisher crash loop)."""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOTS = ("packages", "apps", "scripts")
RESERVED = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
        "message",
        "asctime",
    }
)


def _collisions(source: str, label: str) -> list[str]:
    hits: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg != "extra" or not isinstance(keyword.value, ast.Dict):
                continue
            for key in keyword.value.keys:
                if isinstance(key, ast.Constant) and key.value in RESERVED:
                    hits.append(f"{label}:{key.lineno} extra key {key.value!r}")
    return hits


def test_the_scan_finds_a_reserved_key() -> None:
    source = 'logger.info("x", extra={"created": 1, "fine": 2})\n'
    assert _collisions(source, "sample.py") == ["sample.py:1 extra key 'created'"]


def test_no_log_extra_literal_uses_a_log_record_attribute() -> None:
    hits: list[str] = []
    for root in SOURCE_ROOTS:
        for path in sorted((REPO_ROOT / root).rglob("*.py")):
            if "node_modules" in path.parts:
                continue
            label = path.relative_to(REPO_ROOT).as_posix()
            hits.extend(_collisions(path.read_text(encoding="utf-8"), label))
    assert hits == []
