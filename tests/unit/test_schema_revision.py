"""The schema revision constant and the readiness row mapping (ADR-071, DATA_MODEL §4.1).

The constant is checked against the Alembic scripts here, offline, because the API image does
not contain ``migrations/``: a revision added without appending it to the tuple fails this test.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from agentpay.infrastructure.db import schema_revision
from agentpay.infrastructure.db.schema_revision import (
    EXPECTED_SCHEMA_REVISION,
    KNOWN_SCHEMA_REVISIONS,
    SchemaRevisionStatus,
    schema_revision_status,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

KNOWN = ("aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc")


def _script_directory() -> ScriptDirectory:
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.attributes["configure_logger"] = False
    return ScriptDirectory.from_config(config)


@pytest.fixture(autouse=True)
def _no_database_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTPAY_POSTGRES_MIGRATION_PASSWORD", raising=False)
    monkeypatch.delenv("AGENTPAY_POSTGRES_APP_PASSWORD", raising=False)


# ---- the constant matches the scripts ----------------------------------------------------------


def test_known_revisions_equal_the_script_chain_from_base_to_head() -> None:
    script = _script_directory()

    assert len(script.get_heads()) == 1
    # walk_revisions yields head first; the constant is base first.
    chain = tuple(rev.revision for rev in script.walk_revisions("base", "heads"))[::-1]

    assert chain == KNOWN_SCHEMA_REVISIONS


def test_expected_revision_is_the_single_script_head() -> None:
    assert tuple(_script_directory().get_heads()) == (EXPECTED_SCHEMA_REVISION,)
    assert KNOWN_SCHEMA_REVISIONS[-1] == EXPECTED_SCHEMA_REVISION


def test_known_revisions_hold_no_duplicate() -> None:
    assert len(set(KNOWN_SCHEMA_REVISIONS)) == len(KNOWN_SCHEMA_REVISIONS)


@pytest.mark.parametrize("revision", KNOWN_SCHEMA_REVISIONS)
def test_every_known_revision_has_the_shape_readiness_accepts(revision: str) -> None:
    # ADR-075: a known revision of any other shape would read as invalid and never be ready.
    assert len(revision) == 12
    assert set(revision) <= set("0123456789abcdef")
    assert schema_revision_status([(revision,)]) != SchemaRevisionStatus.INVALID


def test_the_module_imports_nothing() -> None:
    # ADR-071: the running process learns the expected revision without Alembic or migrations/.
    source = Path(schema_revision.__file__).read_text(encoding="utf-8")
    imports = [
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Import | ast.ImportFrom)
    ]

    assert imports == []


# ---- every DATA_MODEL §4.1 row ----------------------------------------------------------------


def test_one_row_at_the_last_known_revision_is_current() -> None:
    assert schema_revision_status([("cccccccccccc",)], KNOWN) == SchemaRevisionStatus.CURRENT


@pytest.mark.parametrize("revision", ["aaaaaaaaaaaa", "bbbbbbbbbbbb"])
def test_one_row_at_an_earlier_known_revision_is_behind(revision: str) -> None:
    assert schema_revision_status([(revision,)], KNOWN) == SchemaRevisionStatus.BEHIND


@pytest.mark.parametrize("revision", ["dddddddddddd", "0123456789ab"])
def test_one_row_at_a_well_shaped_revision_not_in_the_tuple_is_unknown(revision: str) -> None:
    assert schema_revision_status([(revision,)], KNOWN) == SchemaRevisionStatus.UNKNOWN


@pytest.mark.parametrize(
    "revision",
    ["CCCCCCCCCCCC", "cccccccccccc ", "", "f" * 32, "abc\nx", "cccccccccccg"],
    ids=["upper", "space-padded", "empty", "hex-32", "newline", "non-hex"],
)
def test_one_row_that_is_not_12_lower_case_hex_characters_is_invalid(revision: str) -> None:
    # ADR-075: checked before the tuple, so a malformed value is never "ahead".
    assert schema_revision_status([(revision,)], KNOWN) == SchemaRevisionStatus.INVALID


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [("cccccccccccc",), ("cccccccccccc",)],
        [("bbbbbbbbbbbb",), ("cccccccccccc",)],
        [()],
        [("cccccccccccc", "extra")],
        [(None,)],
        [(12,)],
        [(b"cccccccccccc",)],
    ],
)
def test_anything_but_one_row_holding_one_string_is_invalid(rows: list[tuple[object, ...]]) -> None:
    assert schema_revision_status(rows, KNOWN) == SchemaRevisionStatus.INVALID


def test_the_default_known_revisions_are_the_module_constant() -> None:
    assert schema_revision_status([(EXPECTED_SCHEMA_REVISION,)]) == SchemaRevisionStatus.CURRENT
    if len(KNOWN_SCHEMA_REVISIONS) > 1:
        behind: list[tuple[object, ...]] = [(KNOWN_SCHEMA_REVISIONS[-2],)]
        assert schema_revision_status(behind) == SchemaRevisionStatus.BEHIND
