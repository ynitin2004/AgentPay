"""The SQLAlchemy tables name the same tables, columns, constraints, and indexes as the M1
identity migration, the M2 migration (f4472ce48603), the M3 migration (f86fd9327d90), the
M4 migration (69a91957fb9a), the M5 migration (3ce4f2d51d45), the M6 migration
(083e20abea67) and the M8 migration (054dda388d6a), without a database.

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

from agentpay.audit.actions import ResourceType
from agentpay.infrastructure.db import tables
from agentpay.infrastructure.db.schema_revision import EXPECTED_SCHEMA_REVISION

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "migrations"
    / "versions"
    / "20261217_18bb3aa4fb5a_m1_identity.py"
)
HARDENING = MIGRATION.with_name("20261217_4f0ffc4a5b5a_schema_hardening.py")
PATH_AND_REASON = MIGRATION.with_name("20261217_446d3cbf2d46_security_events_path_and_reason.py")
M2 = MIGRATION.with_name("20261218_f4472ce48603_m2_policies_purchases.py")
TABLE_DDL = (
    "TENANTS",
    "AGENTS",
    "AGENT_CREDENTIALS",
    "HUMAN_PRINCIPALS",
    "TENANT_MEMBERSHIPS",
    "AUDIT_EVENTS",
    "SECURITY_EVENTS",
)
M2_TABLE_DDL = (
    "SPENDING_POLICIES",
    "POLICY_VERSIONS",
    "POLICY_LIMITS",
    "PURCHASE_REQUESTS",
    "IDEMPOTENCY_RECORDS",
)
M3 = MIGRATION.with_name("20261218_f86fd9327d90_m3_budget_reservations.py")
M3_TABLE_DDL = ("BUDGET_BUCKETS", "SPENDING_RESERVATIONS")
M4 = MIGRATION.with_name("20261218_69a91957fb9a_m4_approvals.py")
M4_TABLE_DDL = ("APPROVALS",)
# The M4 statements that change tables created earlier (DATA_MODEL §18.3).
M4_ALTERATIONS = ("MEMBERSHIP_KEY", "REQUEST_EXPIRES_AT", "REQUEST_CHECKS", "IDEMPOTENCY_CHANGES")
M5 = MIGRATION.with_name("20261224_3ce4f2d51d45_m5_grants_executions.py")
M5_TABLE_DDL = ("AUTHORIZATION_GRANTS", "EXECUTION_ATTEMPTS")
# The one M5 statement that adds a constraint name to a table created earlier (DATA_MODEL
# §19.3); every other M5 change to an earlier table drops and re-adds under the same name.
M5_ALTERATIONS = ("REQUEST_CHANGES",)
M6 = MIGRATION.with_name("20261224_083e20abea67_m6_outbox_inbox.py")
M6_TABLE_DDL = ("OUTBOX_EVENTS", "CONSUMER_INBOX")
M7 = MIGRATION.with_name("20261228_7d3e5a91c2b4_m7_audit_index_token_role.py")
M8 = MIGRATION.with_name("20261228_054dda388d6a_m8_webhooks.py")
M8_TABLE_DDL = ("WEBHOOK_ENDPOINTS", "WEBHOOK_DELIVERIES")

_CREATE_TABLE = re.compile(r"CREATE TABLE agentpay\.(\w+) \(")
_COLUMN = re.compile(
    r"^\s+(\w+)\s+"
    r"(uuid|text\[\]|text|timestamptz|date|bytea|boolean|jsonb|inet|integer|bigint|smallint"
    r"|char\(3\))"
    r"\s+(NOT NULL|NULL)",
    re.MULTILINE,
)
# Added outside a CREATE TABLE: ALTER TABLE agentpay.<table> ADD CONSTRAINT <name>.
_ADDED_CONSTRAINT = re.compile(r"ALTER TABLE agentpay\.(\w+) ADD CONSTRAINT (\w+)\s")
# One ALTER TABLE with several clauses (the M4 revision).
_ALTERED_TABLE = re.compile(r"ALTER TABLE agentpay\.(\w+)\s")
_ADD_CONSTRAINT_CLAUSE = re.compile(r"\bADD CONSTRAINT (\w+)\s")
_DROP_CONSTRAINT_CLAUSE = re.compile(r"\bDROP CONSTRAINT (\w+)\b")
_ADD_COLUMN_CLAUSE = re.compile(r"\bADD COLUMN (\w+) (uuid|timestamptz) NULL\b")
_DROP_NOT_NULL_CLAUSE = re.compile(r"\bALTER COLUMN (\w+) DROP NOT NULL\b")
_CONSTRAINT = re.compile(r"CONSTRAINT (\w+)\s")
_INDEX = re.compile(r"CREATE (?:UNIQUE )?INDEX (\w+) ON agentpay\.(\w+) ")


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def migration() -> ModuleType:
    return _load("m1_identity_migration", MIGRATION)


@pytest.fixture(scope="module")
def path_and_reason() -> ModuleType:
    return _load("m1_path_and_reason_migration", PATH_AND_REASON)


@pytest.fixture(scope="module")
def m2() -> ModuleType:
    return _load("m2_policies_purchases_migration", M2)


@pytest.fixture(scope="module")
def m3() -> ModuleType:
    return _load("m3_budget_reservations_migration", M3)


@pytest.fixture(scope="module")
def m4() -> ModuleType:
    return _load("m4_approvals_migration", M4)


@pytest.fixture(scope="module")
def m5() -> ModuleType:
    return _load("m5_grants_executions_migration", M5)


@pytest.fixture(scope="module")
def m6() -> ModuleType:
    return _load("m6_outbox_inbox_migration", M6)


@pytest.fixture(scope="module")
def m7() -> ModuleType:
    return _load("m7_audit_index_token_role_migration", M7)


@pytest.fixture(scope="module")
def m8() -> ModuleType:
    return _load("m8_webhooks_migration", M8)


def _m4_alterations(
    m4: ModuleType, names: tuple[str, ...] = M4_ALTERATIONS
) -> list[tuple[str, str]]:
    """(table, statement) for each ALTER TABLE ``names`` of ``m4`` on a table created earlier."""
    altered = []
    for name in names:
        statement = getattr(m4, name)
        match = _ALTERED_TABLE.search(statement)
        assert match is not None, name
        altered.append((match.group(1), statement))
    return altered


def _tables_in(module: ModuleType, names: tuple[str, ...]) -> dict[str, str]:
    found: dict[str, str] = {}
    for name in names:
        ddl = getattr(module, name)
        match = _CREATE_TABLE.search(ddl)
        assert match is not None, name
        found[match.group(1)] = ddl
    return found


def _migration_tables(migration: ModuleType) -> dict[str, str]:
    return _tables_in(migration, TABLE_DDL)


def _all_tables(
    migration: ModuleType,
    m2: ModuleType,
    m3: ModuleType,
    m4: ModuleType,
    m5: ModuleType,
    m6: ModuleType,
    m8: ModuleType,
) -> dict[str, str]:
    return (
        _migration_tables(migration)
        | _tables_in(m2, M2_TABLE_DDL)
        | _tables_in(m3, M3_TABLE_DDL)
        | _tables_in(m4, M4_TABLE_DDL)
        | _tables_in(m5, M5_TABLE_DDL)
        | _tables_in(m6, M6_TABLE_DDL)
        | _tables_in(m8, M8_TABLE_DDL)
    )


def _later_added_constraints(m2: ModuleType, m3: ModuleType) -> set[tuple[str, str]]:
    added = set(_ADDED_CONSTRAINT.findall(m2.CURRENT_VERSION_FKEY))
    added |= set(_ADDED_CONSTRAINT.findall(m3.RESERVATION_TARGET_KEY))
    added |= {(table, constraint) for table, constraint, _definition in m3.ADDED}
    return added | {(table, constraint) for table, constraint in m2.NAME_CHECKS}


def _type_name(column: sa.Column[Any]) -> str:
    rendered = column.type.compile(dialect=postgresql.dialect()).lower()
    return {
        "timestamp with time zone": "timestamptz",
        "text[]": "text[]",
    }.get(rendered, rendered)


def test_the_metadata_has_exactly_the_migrations_tables(
    migration: ModuleType,
    m2: ModuleType,
    m3: ModuleType,
    m4: ModuleType,
    m5: ModuleType,
    m6: ModuleType,
    m8: ModuleType,
) -> None:
    assert set(tables.metadata.tables) == {
        f"agentpay.{name}" for name in _all_tables(migration, m2, m3, m4, m5, m6, m8)
    }


def test_columns_types_and_nullability_match(
    migration: ModuleType,
    m2: ModuleType,
    m3: ModuleType,
    m4: ModuleType,
    m5: ModuleType,
    m6: ModuleType,
    m8: ModuleType,
) -> None:
    for name, ddl in _all_tables(migration, m2, m3, m4, m5, m6, m8).items():
        expected = [(c, t, n == "NULL") for c, t, n in _COLUMN.findall(ddl)]
        # M4 appends nullable columns and drops one NOT NULL on earlier tables.
        for table_name, statement in _m4_alterations(m4):
            if table_name != name:
                continue
            relaxed = set(_DROP_NOT_NULL_CLAUSE.findall(statement))
            expected = [(c, t, nullable or c in relaxed) for c, t, nullable in expected]
            expected += [(c, t, True) for c, t in _ADD_COLUMN_CLAUSE.findall(statement)]
        table = tables.metadata.tables[f"agentpay.{name}"]
        actual = [(c.name, _type_name(c), bool(c.nullable)) for c in table.columns]
        assert actual == expected, name


def test_constraint_names_match(
    migration: ModuleType,
    path_and_reason: ModuleType,
    m2: ModuleType,
    m3: ModuleType,
    m4: ModuleType,
    m5: ModuleType,
    m6: ModuleType,
    m8: ModuleType,
) -> None:
    alterations = _m4_alterations(m4) + _m4_alterations(m5, M5_ALTERATIONS)
    for name, ddl in _all_tables(migration, m2, m3, m4, m5, m6, m8).items():
        table = tables.metadata.tables[f"agentpay.{name}"]
        actual = {str(c.name) for c in table.constraints}
        expected = set(_CONSTRAINT.findall(ddl))
        expected |= {constraint for t, constraint, _ in path_and_reason.ADDED if t == name}
        expected |= {constraint for t, constraint in _later_added_constraints(m2, m3) if t == name}
        for table_name, statement in alterations:
            if table_name == name:
                expected -= set(_DROP_CONSTRAINT_CLAUSE.findall(statement))
                expected |= set(_ADD_CONSTRAINT_CLAUSE.findall(statement))
        assert actual == expected, name


def test_index_names_match(
    migration: ModuleType,
    m2: ModuleType,
    m3: ModuleType,
    m4: ModuleType,
    m5: ModuleType,
    m6: ModuleType,
    m7: ModuleType,
    m8: ModuleType,
) -> None:
    statements = "\n".join(
        (
            *migration.INDEXES,
            *m2.INDEXES,
            *m3.INDEXES,
            *m4.REQUEST_INDEXES,
            m5.OPEN_EXPIRY_INDEX_M5,
            m5.EXECUTION_DISPATCH_INDEX,
            m6.OUTBOX_UNPUBLISHED_INDEX,
            m6.EXECUTION_RECONCILIATION_INDEX,
            m7.RESOURCE_INDEX,
            *m8.ENDPOINT_INDEXES,
            *m8.DELIVERY_INDEXES,
        )
    )
    expected = {(index, table) for index, table in _INDEX.findall(statements)}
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
    return _load("m1_schema_hardening_migration", HARDENING)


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


def test_the_metadata_checks_are_the_latest_definitions(
    hardening: ModuleType,
    path_and_reason: ModuleType,
    m2: ModuleType,
    m3: ModuleType,
    m4: ModuleType,
    m5: ModuleType,
    m8: ModuleType,
) -> None:
    checks = _check_texts()
    latest = {constraint: after for _t, constraint, _b, after in hardening.CHANGES}
    latest |= {constraint: after for _t, constraint, _b, after in path_and_reason.CHANGES}
    latest |= {constraint: definition for _t, constraint, definition in path_and_reason.ADDED}
    latest["audit_events_resource_type_valid"] = m2._resource_type_check(m2.RESOURCE_TYPES_AFTER)
    latest |= {constraint: m2.NAME_CHECK for _t, constraint in m2.NAME_CHECKS}
    latest |= {constraint: after for _t, constraint, _b, after in m3.CHANGES}
    latest |= {constraint: definition for _t, constraint, definition in m3.ADDED}
    # The three M4 replacements whose definitions the revision names (DATA_MODEL §18.3); the
    # integration catalogue comparison covers every other M4 CHECK.
    latest["purchase_requests_status_valid"] = m4.STATUS_AFTER
    latest["idempotency_records_operation_valid"] = m4.OPERATION_AFTER
    latest["idempotency_records_response_status_valid"] = m4.RESPONSE_STATUS_AFTER
    # M5 (DATA_MODEL §19.3) replaces those three, the scopes list, the idempotency principal
    # shape and key format, the decision/status rule, and every agp_ backstop (grt_ added).
    latest["purchase_requests_status_valid"] = m5.STATUS_M5
    latest["purchase_requests_decision_status"] = m5.DECISION_STATUS_M5
    latest["agent_credentials_scopes_valid"] = m5.SCOPES_M5
    latest["idempotency_records_operation_valid"] = m5.OPERATION_M5
    latest["idempotency_records_principal_shape"] = m5.PRINCIPAL_SHAPE_M5
    latest["idempotency_records_response_status_valid"] = m5.RESPONSE_STATUS_M5
    latest["idempotency_records_key_format"] = m5.KEY_FORMAT_M5
    for _table, backstops in m5.BACKSTOPS:
        latest |= {constraint: after for constraint, _before, after in backstops}
    # ADR-137: the grant and execution resource types.
    latest["audit_events_resource_type_valid"] = m5._resource_type_check(m5.RESOURCE_TYPES_M5)
    # M8 (DATA_MODEL §22.5, §22.11): every grt_ backstop gains whsec_ (ADR-180), and the
    # webhook_endpoint resource type.
    for _table, backstops in m8.BACKSTOPS:
        latest |= {constraint: after for constraint, _before, after in backstops}
    latest["audit_events_resource_type_valid"] = (
        "resource_type IN (" + ", ".join(f"'{r}'" for r in m8.RESOURCE_TYPES_M8) + ")"
    )
    for constraint, definition in latest.items():
        assert checks[constraint] == definition, constraint
    assert "purchase_requests_decision_status_m2" not in checks


def test_the_m4_revision_restores_the_m2_definitions_and_follows_m3(
    m2: ModuleType, m3: ModuleType, m4: ModuleType
) -> None:
    assert m4.down_revision == m3.revision

    def squeezed(text: str) -> str:
        return "".join(text.split())

    # The downgrade restores what M2 created, verbatim (M3 did not change these).
    for ddl, constraint, before in (
        (m2.PURCHASE_REQUESTS, "purchase_requests_status_valid", m4.STATUS_BEFORE),
        (m2.PURCHASE_REQUESTS, "purchase_requests_decision_status_m2", m4.DECISION_STATUS_M2),
        (m2.IDEMPOTENCY_RECORDS, "idempotency_records_operation_valid", m4.OPERATION_BEFORE),
        (
            m2.IDEMPOTENCY_RECORDS,
            "idempotency_records_response_status_valid",
            m4.RESPONSE_STATUS_BEFORE,
        ),
    ):
        assert squeezed(f"{constraint} CHECK ({before})") in squeezed(ddl), constraint
        assert squeezed(f"CONSTRAINT {constraint} CHECK ({before})") in squeezed(
            m4.REQUEST_RESTORE + m4.IDEMPOTENCY_RESTORE
        ), constraint
    # The approve-time catalogue: the purchase catalogue with AGENT_REVOKED after
    # AGENT_SUSPENDED (OQ-M4-9), as the approvals CHECK lists it.
    approval_codes = tables.APPROVAL_REASON_CODES
    assert approval_codes == ("AGENT_SUSPENDED", "AGENT_REVOKED", *tables.PURCHASE_REASON_CODES[1:])
    listed = m4.APPROVALS.split("revalidation_reason_codes <@ ARRAY[", 1)[1].split("]", 1)[0]
    assert tuple(re.findall(r"'(\w+)'", listed)) == tables.APPROVAL_REASON_CODES


def test_the_m5_revision_restores_the_earlier_definitions_and_follows_m4(
    hardening: ModuleType,
    path_and_reason: ModuleType,
    m2: ModuleType,
    m3: ModuleType,
    m4: ModuleType,
    m5: ModuleType,
) -> None:
    assert m5.down_revision == m4.revision
    # ADR-137: M4 left the resource types as M3 wrote them; M5 appends the two M5 kinds, and the
    # domain enum is exactly the widened list.
    assert m5.RESOURCE_TYPES_M4 == m3.RESOURCE_TYPES_AFTER
    assert m5._resource_type_check(m5.RESOURCE_TYPES_M4) == m3._resource_type_check(
        m3.RESOURCE_TYPES_AFTER
    )
    widened = (*m3.RESOURCE_TYPES_AFTER, "authorization_grant", "execution_attempt")
    assert widened == m5.RESOURCE_TYPES_M5

    def squeezed(text: str) -> str:
        return "".join(text.split())

    # The downgrade restores what the revisions before it defined, verbatim.
    assert m5.STATUS_M4 == m4.STATUS_AFTER
    assert m5.OPERATION_M4 == m4.OPERATION_AFTER
    assert m5.RESPONSE_STATUS_M4 == m4.RESPONSE_STATUS_AFTER
    assert squeezed(m5.DECISION_STATUS_M4) in squeezed(m4.REQUEST_CHECKS)
    assert squeezed(m5.PRINCIPAL_SHAPE_M4) in squeezed(m4.IDEMPOTENCY_CHANGES)
    assert squeezed(f"idempotency_records_key_format CHECK ({m5.KEY_FORMAT_M4})") in squeezed(
        m2.IDEMPOTENCY_RECORDS
    )
    scopes = {constraint: after for _t, constraint, _b, after in path_and_reason.CHANGES}
    assert scopes["agent_credentials_scopes_valid"] == m5.SCOPES_M4
    assert squeezed(m5.OPEN_EXPIRY_INDEX_M4) == squeezed(m4.REQUEST_INDEXES[1])
    previous = {constraint: after for _t, constraint, _b, after in hardening.CHANGES}
    previous |= {constraint: definition for _t, constraint, definition in path_and_reason.ADDED}
    previous |= {constraint: m2.NAME_CHECK for _t, constraint in m2.NAME_CHECKS}
    created = squeezed(m2.PURCHASE_REQUESTS + m4.APPROVALS)
    for _table, backstops in m5.BACKSTOPS:
        for constraint, before, after in backstops:
            if constraint in previous:
                assert before == previous[constraint], constraint
            else:
                assert squeezed(f"{constraint} CHECK ({before})") in created, constraint
            # The upgrade only adds grt_ refusals to the M4 rule.
            assert "grt_" not in before, constraint
            assert after.startswith(before.rstrip(")")), constraint
            assert after.count("grt_") == before.count("agp_") == 1, constraint
    # Every CHECK that refused agp_ before M5 now refuses grt_ too (ADR-120).
    for constraint, definition in _check_texts().items():
        if "agp_" in definition:
            assert definition.count("grt_") == definition.count("agp_"), constraint
    # The metadata constants are the M5 lists.
    status = "status IN (" + ", ".join(f"'{s}'" for s in tables.PURCHASE_STATUSES) + ")"
    assert status == m5.STATUS_M5
    operations = ", ".join(f"'{op}'" for op in tables.IDEMPOTENCY_OPERATIONS)
    assert f"operation IN ({operations})" == m5.OPERATION_M5


def test_the_m7_revision_follows_m6(m6: ModuleType, m7: ModuleType) -> None:
    assert m7.down_revision == m6.revision
    # The metadata index is the migration's (DATA_MODEL §21.2).
    index = next(i for i in tables.audit_events.indexes if i.name == m7.INDEX_NAME)
    assert [str(e).rsplit(".", 1)[-1] for e in index.expressions] == [
        "tenant_id",
        "resource_type",
        "resource_id",
        "created_at DESC",
        "id DESC",
    ]
    assert "(tenant_id, resource_type, resource_id, created_at DESC, id DESC)" in m7.RESOURCE_INDEX


def test_the_m8_revision_follows_m7_is_the_expected_head_and_restores_m7(
    m5: ModuleType, m6: ModuleType, m7: ModuleType, m8: ModuleType
) -> None:
    assert m8.down_revision == m7.revision
    assert m8.revision == EXPECTED_SCHEMA_REVISION

    def squeezed(text: str) -> str:
        return "".join(text.split())

    # The downgrade restores the M7 definitions verbatim: M5's backstops and key format, M6's
    # two outbox CHECKs, and M5's resource types (M6 and M7 changed none of them).
    m7_definitions = {c: after for _t, checks in m5.BACKSTOPS for c, _before, after in checks}
    m7_definitions["idempotency_records_key_format"] = m5.KEY_FORMAT_M5
    assert m8.RESOURCE_TYPES_M7 == m5.RESOURCE_TYPES_M5
    backstops = [check for _table, checks in m8.BACKSTOPS for check in checks]
    for constraint, before, after in backstops:
        if constraint.startswith("outbox_events_"):
            assert squeezed(f"{constraint} CHECK ({before})") in squeezed(m6.OUTBOX_EVENTS)
        else:
            assert before == m7_definitions[constraint], constraint
        # The upgrade only adds one whsec_ refusal beside the grt_ one.
        assert "whsec_" not in before, constraint
        assert after.count("whsec_") == after.count("grt_") == 1, constraint
        column = re.search(r"(\S+) !~\* 'grt_'", before)
        assert column is not None, constraint
        clause = f"{column.group(1)} !~* 'whsec_'"
        assert after in (f"{before} AND {clause}", f"{before[:-1]} AND {clause})"), constraint
    # Every M7 constraint that refused grt_ is in the list (DATA_MODEL §22.5), once.
    assert {c for c, _b, _a in backstops} == set(m7_definitions) | {
        "outbox_events_correlation_id_format",
        "outbox_events_payload_valid",
    }
    assert len(backstops) == len({c for c, _b, _a in backstops}) == 11
    # In the metadata, every CHECK that refuses grt_ also refuses whsec_, and the two new
    # tables refuse all three prefixes in their URL and body.
    for constraint, definition in _check_texts().items():
        assert definition.count("whsec_") == definition.count("grt_"), constraint
    assert (*m8.RESOURCE_TYPES_M7, "webhook_endpoint") == m8.RESOURCE_TYPES_M8
    # The domain enum is exactly the M8 list (M8-06b added WEBHOOK_ENDPOINT).
    assert tuple(member.value for member in ResourceType) == m8.RESOURCE_TYPES_M8
    # The metadata lists are the migration's (API_SPEC §21.6.1, §21.4.3).
    assert tuple(re.findall(r"'([a-z_.]+)'", m8.EVENT_TYPES)) == tables.WEBHOOK_EVENT_TYPES
    assert "policy.version_created" not in tables.WEBHOOK_EVENT_TYPES
    assert all(f"'{f}'" in m8.WEBHOOK_DELIVERIES for f in tables.WEBHOOK_FAILURES)
    assert all(f"'{s}'" in m8.WEBHOOK_DELIVERIES for s in tables.WEBHOOK_DELIVERY_STATUSES)
    assert all(f"'{s}'" in m8.WEBHOOK_ENDPOINTS for s in tables.WEBHOOK_ENDPOINT_STATUSES)


def test_the_m6_revision_restores_the_m5_execution_trigger_and_follows_m5(
    m5: ModuleType, m6: ModuleType, m7: ModuleType
) -> None:
    assert m6.down_revision == m5.revision
    assert m7.down_revision == m6.revision
    # The downgrade restores 3ce4f2d51d45's body byte for byte (CREATE OR REPLACE keeps the
    # function's owner, ACL and trigger).
    restored = m5.EXECUTION_REOPEN_FUNCTION.replace(
        "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1
    )
    assert restored == m6.EXECUTION_REOPEN_M5
    # The M6 body differs only by the one RECONCILIATION_REQUIRED branch, placed before the M5
    # terminal branch so it is reached.
    assert m6.EXECUTION_REOPEN_M6.replace(m6.RECONCILIATION_EXIT, "") == m6.EXECUTION_REOPEN_M5
    m6_body = m6.EXECUTION_REOPEN_M6
    assert m6_body.index("OLD.status = 'RECONCILIATION_REQUIRED'") < m6_body.index(
        "OLD.status <> 'PENDING'"
    )
    assert m6.RECONCILIATION_EXIT.count("CONSTRAINT = 'execution_attempts_terminal'") == 1
    # The metadata lists are the migration's.
    assert all(f"'{t}'" in m6.OUTBOX_EVENTS for t in tables.OUTBOX_EVENT_TYPES)
    assert m6.OUTBOX_EVENTS.count("'execution.") == 4 + 1  # four types and the LIKE pattern
    assert all(f"'{c}'" in m6.OUTBOX_EVENTS for c in tables.OUTBOX_ERROR_CODES)


def test_the_m3_revision_restores_the_m2_definitions_and_follows_m2(
    migration: ModuleType, m2: ModuleType, m3: ModuleType
) -> None:
    assert m3.down_revision == m2.revision

    def squeezed(text: str) -> str:
        return "".join(text.split())

    # The downgrade restores the definitions the earlier revisions created, verbatim.
    before = {constraint: definition for _t, constraint, definition, _a in m3.CHANGES}
    assert before["audit_events_resource_type_valid"] == m2._resource_type_check(
        m2.RESOURCE_TYPES_AFTER
    )
    restored = (
        (migration.AUDIT_EVENTS, "audit_events_actor_type_valid"),
        (migration.AUDIT_EVENTS, "audit_events_actor_id_matches_type"),
        (m2.PURCHASE_REQUESTS, "purchase_requests_reason_codes_valid"),
    )
    for ddl, constraint in restored:
        expected = squeezed(f"{constraint} CHECK ({before[constraint]})")
        assert expected in squeezed(ddl), constraint
    after = {constraint: definition for _t, constraint, _b, definition in m3.CHANGES}
    assert "'DAILY_LIMIT_EXCEEDED'" in after["purchase_requests_reason_codes_valid"]
    assert tables.PURCHASE_REASON_CODES == m3.REASON_CODES_AFTER


def test_the_m2_revision_widens_the_m1_resource_types_and_follows_m1_23(
    migration: ModuleType, path_and_reason: ModuleType, m2: ModuleType
) -> None:
    assert m2.down_revision == path_and_reason.revision
    # The downgrade restores the identity revision's list verbatim.
    before = m2._resource_type_check(m2.RESOURCE_TYPES_BEFORE)
    assert f"audit_events_resource_type_valid CHECK ( {before})" in " ".join(
        migration.AUDIT_EVENTS.split()
    )
    widened = (*m2.RESOURCE_TYPES_BEFORE, "policy_version", "purchase_request")
    assert widened == m2.RESOURCE_TYPES_AFTER
    assert m2.NAME_CHECK == "name !~* 'agp_'"


def test_the_path_and_reason_revision_replaces_the_previous_definitions(
    hardening: ModuleType, path_and_reason: ModuleType
) -> None:
    assert path_and_reason.down_revision == "343bce3dc788"
    hardened = {constraint: after for _t, constraint, _b, after in hardening.CHANGES}
    changes = {
        constraint: (before, after) for _t, constraint, before, after in path_and_reason.CHANGES
    }
    assert set(changes) == {"security_events_reason_valid", "agent_credentials_scopes_valid"}
    # The downgrade restores exactly what the revision before it defined (the reason list is
    # compared with the identity revision's in the test below).
    scopes_before, scopes_after = changes["agent_credentials_scopes_valid"]
    assert scopes_before == hardened["agent_credentials_scopes_valid"]
    assert scopes_after == (
        f"CASE WHEN array_ndims(scopes) > 1 THEN false ELSE ({scopes_before}) END"
    )
    reasons_before, reasons_after = changes["security_events_reason_valid"]
    assert reasons_before == path_and_reason.reason_check(path_and_reason.REASONS_BEFORE)
    assert reasons_after == path_and_reason.reason_check(path_and_reason.REASONS_AFTER)
    assert (*path_and_reason.REASONS_BEFORE, "forbidden_field") == path_and_reason.REASONS_AFTER
    assert path_and_reason.ADDED == (
        ("security_events", "security_events_path_no_credential", "request_path !~* 'agp_'"),
    )


def test_security_event_reasons_match_the_migration_checks(
    migration: ModuleType, path_and_reason: ModuleType
) -> None:
    check = migration.SECURITY_EVENTS.split("reason IN (", 1)[1].split(")),", 1)[0]
    assert tuple(re.findall(r"'(\w+)'", check)) == path_and_reason.REASONS_BEFORE
    assert path_and_reason.REASONS_AFTER == tables.SECURITY_EVENT_REASONS
