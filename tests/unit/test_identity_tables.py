"""The SQLAlchemy identity tables name the same tables, columns, constraints, and indexes as
the M1 migration, without a database.

This is the fast drift check. The authoritative one builds a database from the metadata and
compares its catalog with the migrated database
(tests/integration/test_identity_schema.py::test_sqlalchemy_tables_build_the_same_catalog_as_the_migration).
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from agentpay.infrastructure.db import tables

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "migrations"
    / "versions"
    / "20261217_18bb3aa4fb5a_m1_identity.py"
)
HARDENING = MIGRATION.with_name("20261217_4f0ffc4a5b5a_schema_hardening.py")
TABLE_DDL = (
    "TENANTS",
    "AGENTS",
    "AGENT_CREDENTIALS",
    "HUMAN_PRINCIPALS",
    "TENANT_MEMBERSHIPS",
    "AUDIT_EVENTS",
    "SECURITY_EVENTS",
)

_CREATE_TABLE = re.compile(r"CREATE TABLE agentpay\.(\w+) \(")
_COLUMN = re.compile(
    r"^\s+(\w+)\s+(uuid|text\[\]|text|timestamptz|bytea|boolean|jsonb|inet)\s+(NOT NULL|NULL)",
    re.MULTILINE,
)
_CONSTRAINT = re.compile(r"CONSTRAINT (\w+)\s")
_INDEX = re.compile(r"CREATE (?:UNIQUE )?INDEX (\w+) ON agentpay\.(\w+) ")


@pytest.fixture(scope="module")
def migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("m1_identity_migration", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _migration_tables(migration: ModuleType) -> dict[str, str]:
    found: dict[str, str] = {}
    for name in TABLE_DDL:
        ddl = getattr(migration, name)
        match = _CREATE_TABLE.search(ddl)
        assert match is not None, name
        found[match.group(1)] = ddl
    return found


def _type_name(column: sa.Column[Any]) -> str:
    rendered = column.type.compile(dialect=postgresql.dialect()).lower()
    return {
        "timestamp with time zone": "timestamptz",
        "text[]": "text[]",
    }.get(rendered, rendered)


def test_the_metadata_has_exactly_the_migrations_tables(migration: ModuleType) -> None:
    assert set(tables.metadata.tables) == {
        f"agentpay.{name}" for name in _migration_tables(migration)
    }


def test_columns_types_and_nullability_match(migration: ModuleType) -> None:
    for name, ddl in _migration_tables(migration).items():
        expected = [(c, t, n == "NULL") for c, t, n in _COLUMN.findall(ddl)]
        table = tables.metadata.tables[f"agentpay.{name}"]
        actual = [(c.name, _type_name(c), bool(c.nullable)) for c in table.columns]
        assert actual == expected, name


def test_constraint_names_match(migration: ModuleType) -> None:
    for name, ddl in _migration_tables(migration).items():
        table = tables.metadata.tables[f"agentpay.{name}"]
        actual = {str(c.name) for c in table.constraints}
        assert actual == set(_CONSTRAINT.findall(ddl)), name


def test_index_names_match(migration: ModuleType) -> None:
    expected = {(index, table) for index, table in _INDEX.findall("\n".join(migration.INDEXES))}
    actual = {
        (str(index.name), table.name)
        for table in tables.metadata.sorted_tables
        for index in table.indexes
    }
    assert actual == expected


def test_the_current_credential_predicate_is_the_partial_index_predicate(
    migration: ModuleType,
) -> None:
    index = next(
        i
        for i in tables.agent_credentials.indexes
        if i.name == "agent_credentials_one_current_per_agent"
    )
    predicate = str(index.dialect_options["postgresql"]["where"])
    assert predicate == tables.CURRENT_CREDENTIAL_PREDICATE
    assert any(
        statement.endswith(f" WHERE {tables.CURRENT_CREDENTIAL_PREDICATE}")
        for statement in migration.INDEXES
    )


def test_every_constraint_and_index_is_named_within_postgres_identifier_limit() -> None:
    for table in tables.metadata.sorted_tables:
        for item in [*table.constraints, *table.indexes]:
            assert isinstance(item.name, str), table.name
            assert len(item.name) <= 63, item.name


@pytest.fixture(scope="module")
def hardening() -> ModuleType:
    spec = importlib.util.spec_from_file_location("m1_schema_hardening_migration", HARDENING)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _check_texts() -> dict[str, str]:
    return {
        str(constraint.name): str(constraint.sqltext)
        for table in tables.metadata.sorted_tables
        for constraint in table.constraints
        if isinstance(constraint, sa.CheckConstraint)
    }


def test_the_hardening_revision_replaces_checks_of_the_identity_revision(
    migration: ModuleType, hardening: ModuleType
) -> None:
    assert hardening.down_revision == migration.revision
    ddl = "\n".join(_migration_tables(migration).values())
    for table, constraint, before, after in hardening.CHANGES:
        # The downgrade restores the identity revision's definition verbatim, and the upgrade
        # only adds a conjunct to it under the same constraint name.
        assert f"CONSTRAINT {constraint} " in getattr(migration, table.upper())
        assert " ".join(before.split()) in " ".join(ddl.split()), constraint
        assert after.startswith(before) or after.endswith(before), constraint
        assert after != before, constraint


def test_the_metadata_checks_are_the_hardened_definitions(hardening: ModuleType) -> None:
    checks = _check_texts()
    for _table, constraint, _before, after in hardening.CHANGES:
        assert checks[constraint] == after, constraint


def test_security_event_reasons_match_the_migration_check(migration: ModuleType) -> None:
    check = migration.SECURITY_EVENTS.split("reason IN (", 1)[1].split(")),", 1)[0]
    assert tuple(re.findall(r"'(\w+)'", check)) == tables.SECURITY_EVENT_REASONS
