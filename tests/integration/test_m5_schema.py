"""The M5 schema (DATA_MODEL §19.3-§19.5; revision 3ce4f2d51d45) enforced by PostgreSQL.

Task M5-03: every new or replaced CHECK, UNIQUE and foreign key rejects a violating row by its
constraint name and accepts a valid one: ``authorization_grants`` (ADR-124),
``execution_attempts`` (ADR-125), the nine-state ``purchase_requests`` status and the M5
decision/status rule (ADR-127), ``purchase_requests_grant_target_key``, the widened scopes
CHECK, the ``execution.create`` idempotency rules (ADR-126) and the ``grt_`` backstops
(ADR-120). The three triggers refuse every illegal transition, every update of a terminal row,
every insert that is not born in the first state, a hash change on a non-``ISSUED`` grant and
an ``attempt_count`` jump (F-91), for ``agentpay_app`` and for the table owner. The application
role has exactly the §19.5 privileges. The revision's upgrade, backfill and downgrade are in
``test_m5_migration.py``.

Every test that writes runs inside a transaction that is rolled back; each expected violation
runs in its own savepoint and is identified by the constraint name PostgreSQL reports.
PostgreSQL runs the BEFORE trigger first, then a row's CHECKs in alphabetical order of name,
then foreign keys, so each violating row breaks only the rule under test, or breaks it first.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA
from .test_m4_schema import (
    NOW,
    TTL,
    _agent,
    _denied,
    _human,
    _insert,
    _insert_rejected,
    _literal,
    _policy,
    _rejected,
    _table,
    _tenant,
)

pytestmark = pytest.mark.integration

GRANT_TTL = timedelta(minutes=5)
TICK = timedelta(microseconds=1)
# Hex letters included, so the upper-case spelling below differs from it.
SIM_UUID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
SIM_REFERENCE = "sim_" + SIM_UUID

Row = dict[str, Any]


def _id() -> uuid.UUID:
    return uuid.uuid4()


# ---- valid rows ------------------------------------------------------------------------------


@dataclass
class World:
    """Tenant ``tenant_id`` with agents ``agent_id`` and ``other_agent_id`` (each with an INR
    policy version) and approver ``approver_id``; a second tenant ``foreign_tenant_id`` with
    agent ``foreign_agent_id``."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    other_agent_id: uuid.UUID
    version_id: uuid.UUID
    other_version_id: uuid.UUID
    approver_id: uuid.UUID
    foreign_tenant_id: uuid.UUID
    foreign_agent_id: uuid.UUID

    def purchase(self, **overrides: Any) -> Row:
        """An AUTHORIZE request of ``agent_id``, born APPROVED, due at NOW + TTL."""
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "merchant_id": "acme", "amount_minor": 30_000, "currency": "INR",
                    "purpose": "Buy a cloud credit pack", "description": None,
                    "status": "APPROVED", "decision": "AUTHORIZE",
                    "reason_codes": ["WITHIN_POLICY"], "policy_version_id": self.version_id,
                    "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                    "created_at": NOW, "updated_at": NOW, "expires_at": NOW + TTL}  # fmt: skip
        return row | overrides

    def add_purchase(self, **overrides: Any) -> Row:
        row = self.purchase(**overrides)
        _insert(self.conn, "purchase_requests", row)
        return row

    def move(self, request_id: uuid.UUID, status: str, at: Any = None) -> None:
        moved = self.conn.execute(
            "UPDATE agentpay.purchase_requests SET status = %s,"
            " updated_at = GREATEST(updated_at, %s) WHERE id = %s",
            (status, at or NOW + TICK, request_id),
        ).rowcount
        assert moved == 1, status

    def grant(self, purchase: Row, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": purchase["tenant_id"],
                    "agent_id": purchase["agent_id"], "purchase_request_id": purchase["id"],
                    "merchant_id": purchase["merchant_id"],
                    "amount_minor": purchase["amount_minor"], "currency": purchase["currency"],
                    "grant_hash": uuid.uuid4().bytes * 2, "hash_key_id": "local",
                    "status": "ISSUED", "expires_at": NOW + GRANT_TTL, "created_at": NOW,
                    "updated_at": NOW, "claimed_at": None, "closed_at": None}  # fmt: skip
        return row | overrides

    def add_grant(self, **overrides: Any) -> Row:
        """A fresh AUTHORIZED request and its ISSUED grant."""
        purchase = self.add_purchase()
        self.move(purchase["id"], "AUTHORIZED")
        row = self.grant(purchase, **overrides)
        _insert(self.conn, "authorization_grants", row)
        return row

    def execution(self, grant: Row, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": grant["tenant_id"], "agent_id": grant["agent_id"],
                    "purchase_request_id": grant["purchase_request_id"], "grant_id": grant["id"],
                    "merchant_id": grant["merchant_id"], "amount_minor": grant["amount_minor"],
                    "currency": grant["currency"], "status": "PENDING", "attempt_count": 0,
                    "next_attempt_at": NOW + TICK, "lease_expires_at": None,
                    "outcome_uncertain": False, "last_error_code": None, "failure_code": None,
                    "simulator_reference": None, "result_recorded_at": None,
                    "created_at": NOW + TICK, "updated_at": NOW + TICK,
                    "completed_at": None}  # fmt: skip
        return row | overrides

    def add_execution(self, **overrides: Any) -> Row:
        """A fresh EXECUTING request, its CLAIMED grant and its PENDING execution."""
        grant = self.add_grant()
        self.conn.execute(
            "UPDATE agentpay.authorization_grants SET status = 'CLAIMED', claimed_at = %s,"
            " updated_at = %s WHERE id = %s",
            (NOW + TICK, NOW + TICK, grant["id"]),
        )
        self.move(grant["purchase_request_id"], "EXECUTING", NOW + 2 * TICK)
        row = self.execution(grant, **overrides)
        _insert(self.conn, "execution_attempts", row)
        return row


def _build_world(conn: psycopg.Connection) -> World:
    tenant_id = _tenant(conn)
    agent_id, other_agent_id = _agent(conn, tenant_id), _agent(conn, tenant_id)
    approver_id = _human(conn, tenant_id)
    foreign_tenant_id = _tenant(conn)
    return World(conn=conn, tenant_id=tenant_id, agent_id=agent_id,
                 other_agent_id=other_agent_id,
                 version_id=_policy(conn, tenant_id, agent_id, approver_id),
                 other_version_id=_policy(conn, tenant_id, other_agent_id, approver_id),
                 approver_id=approver_id, foreign_tenant_id=foreign_tenant_id,
                 foreign_agent_id=_agent(conn, foreign_tenant_id))  # fmt: skip


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    """Written as ``agentpay_app``; rolled back afterwards."""
    with app.transaction(force_rollback=True):
        yield _build_world(app)


@pytest.fixture
def owner_world(migrator: psycopg.Connection) -> Iterator[World]:
    """Written by the table owner; rolled back afterwards."""
    with migrator.transaction(force_rollback=True):
        yield _build_world(migrator)


def _update(conn: psycopg.Connection, table: str, row_id: uuid.UUID, assignment: str,
            params: tuple[Any, ...] = ()) -> int:  # fmt: skip
    return conn.execute(
        # Only test-authored literals are interpolated; values travel as parameters.
        sql.SQL("UPDATE {} SET " + assignment + " WHERE id = %s").format(_table(table)),  # noqa: S608
        (*params, row_id),
    ).rowcount


def _refused(conn: psycopg.Connection, table: str, row_id: uuid.UUID, constraint: str,
             assignment: str, params: tuple[Any, ...] = ()) -> None:  # fmt: skip
    _rejected(
        conn,
        sql.SQL("UPDATE {} SET " + assignment + " WHERE id = %s").format(_table(table)),  # noqa: S608
        (*params, row_id),
        constraint,
    )


# ---- valid rows are accepted -----------------------------------------------------------------


def test_the_application_role_can_write_a_whole_grant_and_execution_life(world: World) -> None:
    execution = world.add_execution()
    # TX-A: dispatched, leased.
    lease = NOW + timedelta(seconds=30)
    assert _update(world.conn, "execution_attempts", execution["id"],
                   "attempt_count = 1, lease_expires_at = %s, next_attempt_at = %s,"
                   " updated_at = %s", (lease, lease, NOW + 3 * TICK)) == 1  # fmt: skip
    # TX-R: an ambiguous answer, retry scheduled.
    assert _update(world.conn, "execution_attempts", execution["id"],
                   "lease_expires_at = NULL, outcome_uncertain = true,"
                   " last_error_code = 'TIMEOUT', next_attempt_at = %s",
                   (NOW + timedelta(seconds=2),)) == 1  # fmt: skip
    # TX-B: success; grant consumed; request settled.
    assert _update(world.conn, "execution_attempts", execution["id"],
                   "attempt_count = 2, status = 'SUCCEEDED', simulator_reference = %s,"
                   " result_recorded_at = %s, completed_at = %s",
                   (SIM_REFERENCE, NOW, NOW + timedelta(seconds=3))) == 1  # fmt: skip
    assert _update(world.conn, "authorization_grants", execution["grant_id"],
                   "status = 'CONSUMED', closed_at = %s",
                   (NOW + timedelta(seconds=3),)) == 1  # fmt: skip
    world.move(execution["purchase_request_id"], "SUCCEEDED", NOW + timedelta(seconds=3))
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_every_new_error_code_and_failure_shape_is_accepted(world: World) -> None:
    for code in ("TEMPORARILY_UNAVAILABLE", "CONNECT_FAILED", "TIMEOUT", "CONNECTION_ERROR",
                 "UNPARSEABLE_RESPONSE", "AUTH_REJECTED", "UNEXPECTED_STATUS",
                 "LEASE_EXPIRED"):  # fmt: skip
        execution = world.add_execution()
        assert _update(world.conn, "execution_attempts", execution["id"],
                       "attempt_count = 1, last_error_code = %s", (code,)) == 1  # fmt: skip
    for failure, uncertain in (("MERCHANT_DECLINED", True), ("MERCHANT_DECLINED", False),
                               ("MERCHANT_UNAVAILABLE", False)):  # fmt: skip
        execution = world.add_execution()
        assert _update(world.conn, "execution_attempts", execution["id"],
                       "attempt_count = 1, status = 'FAILED', failure_code = %s,"
                       " outcome_uncertain = %s, completed_at = %s",
                       (failure, uncertain, NOW + TTL)) == 1  # fmt: skip
    execution = world.add_execution()
    assert _update(world.conn, "execution_attempts", execution["id"],
                   "attempt_count = 1, status = 'RECONCILIATION_REQUIRED',"
                   " outcome_uncertain = true, last_error_code = 'LEASE_EXPIRED'") == 1  # fmt: skip


def test_a_grant_may_live_exactly_3600_seconds_and_be_claimed_until_just_before_expiry(
    world: World,
) -> None:
    grant = world.add_grant(expires_at=NOW + timedelta(seconds=3600))
    assert _update(world.conn, "authorization_grants", grant["id"],
                   "status = 'CLAIMED', claimed_at = %s",
                   (NOW + timedelta(seconds=3600) - TICK,)) == 1  # fmt: skip
    expired = world.add_grant()
    assert _update(world.conn, "authorization_grants", expired["id"],
                   "status = 'EXPIRED', closed_at = %s", (NOW + GRANT_TTL,)) == 1  # fmt: skip


# ---- CHECK constraints -----------------------------------------------------------------------

INFINITY = _literal("'infinity'")

# (constraint, overrides of World.grant) for an insert born ISSUED.
GRANT_INSERT_CASES: list[tuple[str, dict[str, Any]]] = [
    ("authorization_grants_merchant_id_format", {"merchant_id": "Acme"}),
    ("authorization_grants_merchant_id_format", {"merchant_id": "acme-"}),
    ("authorization_grants_amount_range", {"amount_minor": 0}),
    ("authorization_grants_amount_range", {"amount_minor": 9_007_199_254_740_992}),
    ("authorization_grants_currency_supported", {"currency": "EUR"}),
    ("authorization_grants_hash_length", {"grant_hash": b"\x01" * 31}),
    ("authorization_grants_hash_length", {"grant_hash": b"\x01" * 33}),
    ("authorization_grants_hash_key_id_format", {"hash_key_id": "Local"}),
    ("authorization_grants_hash_key_id_format", {"hash_key_id": "a" * 17}),
    ("authorization_grants_lifetime", {"expires_at": NOW}),
    ("authorization_grants_lifetime", {"expires_at": NOW + timedelta(seconds=3600) + TICK}),
    ("authorization_grants_lifetime", {"expires_at": INFINITY}),
    ("authorization_grants_claimed_before_expiry", {"claimed_at": NOW + GRANT_TTL}),
    ("authorization_grants_claimed_before_expiry", {"claimed_at": NOW - TICK}),
    ("authorization_grants_claimed_iff", {"claimed_at": NOW + TICK}),
    ("authorization_grants_closed_iff", {"closed_at": NOW + TICK}),
    ("authorization_grants_timestamps", {"updated_at": NOW - TICK}),
]


@pytest.mark.parametrize(("constraint", "overrides"), GRANT_INSERT_CASES)
def test_a_grant_check_rejects_a_violating_insert(
    world: World, constraint: str, overrides: dict[str, Any]
) -> None:
    purchase = world.add_purchase()
    _insert_rejected(world.conn, "authorization_grants", world.grant(purchase, **overrides),
                     constraint)  # fmt: skip


# (constraint, assignment, params) applied to a fresh ISSUED grant (legal transitions only, so
# the trigger lets them through to the CHECKs).
GRANT_UPDATE_CASES: list[tuple[str, str, tuple[Any, ...]]] = [
    ("authorization_grants_claimed_iff", "status = 'CLAIMED'", ()),
    ("authorization_grants_claimed_before_expiry", "status = 'CLAIMED', claimed_at = %s",
     (NOW + GRANT_TTL,)),
    ("authorization_grants_closed_iff", "status = 'REVOKED'", ()),
    ("authorization_grants_closed_order", "status = 'REVOKED', closed_at = %s", (NOW - TICK,)),
    ("authorization_grants_expiry_not_early", "status = 'EXPIRED', closed_at = %s",
     (NOW + GRANT_TTL - TICK,)),
    ("authorization_grants_timestamps", "grant_hash = %s, updated_at = %s",
     (b"\x09" * 32, NOW - TICK)),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "assignment", "params"), GRANT_UPDATE_CASES)
def test_a_grant_check_rejects_a_violating_update(
    world: World, constraint: str, assignment: str, params: tuple[Any, ...]
) -> None:
    grant = world.add_grant()
    _refused(world.conn, "authorization_grants", grant["id"], constraint, assignment, params)


def test_a_consumed_grant_was_claimed_and_closed_after_its_claim(world: World) -> None:
    grant = world.add_grant()
    assert _update(world.conn, "authorization_grants", grant["id"],
                   "status = 'CLAIMED', claimed_at = %s",
                   (NOW + timedelta(minutes=1),)) == 1  # fmt: skip
    _refused(world.conn, "authorization_grants", grant["id"], "authorization_grants_closed_iff",
             "status = 'CONSUMED'")  # fmt: skip
    _refused(world.conn, "authorization_grants", grant["id"], "authorization_grants_claimed_iff",
             "status = 'CONSUMED', claimed_at = NULL, closed_at = %s", (NOW + TTL,))  # fmt: skip
    _refused(world.conn, "authorization_grants", grant["id"],
             "authorization_grants_closed_order", "status = 'CONSUMED', closed_at = %s",
             (NOW + timedelta(seconds=59),))  # fmt: skip


EXECUTION_INSERT_CASES: list[tuple[str, dict[str, Any]]] = [
    ("execution_attempts_merchant_id_format", {"merchant_id": "ACME"}),
    ("execution_attempts_amount_range", {"amount_minor": 0}),
    ("execution_attempts_currency_supported", {"currency": "inr"}),
    ("execution_attempts_failure_code_iff", {"failure_code": "MERCHANT_DECLINED"}),
    ("execution_attempts_completed_iff", {"completed_at": NOW + TTL}),
    ("execution_attempts_result_iff", {"simulator_reference": SIM_REFERENCE}),
    ("execution_attempts_result_iff", {"result_recorded_at": NOW}),
    ("execution_attempts_timestamps", {"updated_at": NOW}),
    ("execution_attempts_timestamps", {"next_attempt_at": INFINITY}),
    ("execution_attempts_timestamps", {"created_at": _literal("'-infinity'"),
                                       "updated_at": NOW}),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "overrides"), EXECUTION_INSERT_CASES)
def test_an_execution_check_rejects_a_violating_insert(
    world: World, constraint: str, overrides: dict[str, Any]
) -> None:
    grant = world.add_grant()
    _insert_rejected(world.conn, "execution_attempts", world.execution(grant, **overrides),
                     constraint)  # fmt: skip


# (constraint, assignment, params) applied to a fresh PENDING undispatched execution; each keeps
# attempt_count within +1, so the trigger lets it through.
EXECUTION_UPDATE_CASES: list[tuple[str, str, tuple[Any, ...]]] = [
    ("execution_attempts_lease_shape", "lease_expires_at = next_attempt_at", ()),
    ("execution_attempts_lease_shape",
     "attempt_count = 1, lease_expires_at = next_attempt_at + interval '1 second'", ()),
    ("execution_attempts_finished_dispatched",
     "status = 'FAILED', failure_code = 'MERCHANT_DECLINED', completed_at = %s", (NOW + TTL,)),
    ("execution_attempts_last_error_code_valid", "attempt_count = 1, last_error_code = 'BOGUS'",
     ()),
    ("execution_attempts_last_error_code_valid",
     "attempt_count = 1, last_error_code = 'timeout'", ()),
    ("execution_attempts_failure_code_iff",
     "attempt_count = 1, status = 'FAILED', completed_at = %s", (NOW + TTL,)),
    ("execution_attempts_failure_code_iff",
     "attempt_count = 1, status = 'FAILED', failure_code = 'DECLINED', completed_at = %s",
     (NOW + TTL,)),
    ("execution_attempts_failure_code_iff",
     "attempt_count = 1, status = 'SUCCEEDED', failure_code = 'MERCHANT_DECLINED',"
     " simulator_reference = %s, result_recorded_at = %s, completed_at = %s",
     (SIM_REFERENCE, NOW, NOW + TTL)),
    ("execution_attempts_result_iff",
     "attempt_count = 1, status = 'SUCCEEDED', simulator_reference = %s, completed_at = %s",
     (SIM_REFERENCE, NOW + TTL)),
    ("execution_attempts_simulator_reference_format",
     "attempt_count = 1, status = 'SUCCEEDED', simulator_reference = %s,"
     " result_recorded_at = %s, completed_at = %s",
     ("sim_" + SIM_UUID.upper(), NOW, NOW + TTL)),
    ("execution_attempts_simulator_reference_format",
     "attempt_count = 1, status = 'SUCCEEDED', simulator_reference = %s,"
     " result_recorded_at = %s, completed_at = %s",
     (SIM_UUID, NOW, NOW + TTL)),
    ("execution_attempts_completed_iff",
     "attempt_count = 1, status = 'SUCCEEDED', simulator_reference = %s,"
     " result_recorded_at = %s", (SIM_REFERENCE, NOW)),
    ("execution_attempts_completed_iff",
     "attempt_count = 1, status = 'RECONCILIATION_REQUIRED', outcome_uncertain = true,"
     " completed_at = %s", (NOW + TTL,)),
    ("execution_attempts_unavailable_is_certain",
     "attempt_count = 1, status = 'FAILED', failure_code = 'MERCHANT_UNAVAILABLE',"
     " outcome_uncertain = true, completed_at = %s", (NOW + TTL,)),
    ("execution_attempts_reconciliation_is_uncertain",
     "attempt_count = 1, status = 'RECONCILIATION_REQUIRED'", ()),
    ("execution_attempts_timestamps", "updated_at = %s", (NOW,)),
    ("execution_attempts_timestamps", "attempt_count = 1, status = 'FAILED',"
     " failure_code = 'MERCHANT_DECLINED', completed_at = %s", (NOW,)),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "assignment", "params"), EXECUTION_UPDATE_CASES)
def test_an_execution_check_rejects_a_violating_update(
    world: World, constraint: str, assignment: str, params: tuple[Any, ...]
) -> None:
    execution = world.add_execution()
    _refused(world.conn, "execution_attempts", execution["id"], constraint, assignment, params)


def test_attempt_count_stops_at_twenty(world: World) -> None:
    execution = world.add_execution()
    for _ in range(20):
        assert _update(world.conn, "execution_attempts", execution["id"],
                       "attempt_count = attempt_count + 1") == 1  # fmt: skip
    _refused(world.conn, "execution_attempts", execution["id"],
             "execution_attempts_attempt_count_range",
             "attempt_count = attempt_count + 1")  # fmt: skip


def test_the_status_lists_reject_on_their_own(migrator: psycopg.Connection) -> None:
    # Each trigger refuses an unknown status first; prove the CHECKs with the triggers out of
    # the way. The DDL is rolled back.
    with migrator.transaction(force_rollback=True):
        migrator.execute(
            "ALTER TABLE agentpay.authorization_grants"
            " DISABLE TRIGGER authorization_grants_forbid_reopen"
        )
        migrator.execute(
            "ALTER TABLE agentpay.execution_attempts"
            " DISABLE TRIGGER execution_attempts_forbid_reopen"
        )
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests DISABLE TRIGGER purchase_requests_forbid_reopen"
        )
        w = _build_world(migrator)
        purchase = w.add_purchase()
        _insert_rejected(migrator, "authorization_grants", w.grant(purchase, status="issued"),
                         "authorization_grants_status_valid")  # fmt: skip
        grant = w.grant(purchase)
        _insert(migrator, "authorization_grants", grant)
        # attempt_count 1, so execution_attempts_finished_dispatched holds.
        for status in ("pending", "CANCELLED", "RECONCILED"):
            _insert_rejected(migrator, "execution_attempts",
                             w.execution(grant, status=status, attempt_count=1),
                             "execution_attempts_status_valid")  # fmt: skip
        _insert_rejected(migrator, "execution_attempts", w.execution(grant, attempt_count=-1),
                         "execution_attempts_attempt_count_range")  # fmt: skip
        # Every one of the nine plan states is in the request list (the decision rule admits
        # each for REQUIRE_HUMAN_APPROVAL); a tenth is not.
        for status in ("PENDING_APPROVAL", "APPROVED", "DENIED", "AUTHORIZED", "EXECUTING",
                       "SUCCEEDED", "FAILED", "EXPIRED", "CANCELLED"):  # fmt: skip
            _insert(migrator, "purchase_requests", w.purchase(
                status=status, decision="REQUIRE_HUMAN_APPROVAL",
                reason_codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
                updated_at=NOW + TTL))  # fmt: skip
        for status in ("REVOKED", "authorized"):
            _insert_rejected(migrator, "purchase_requests", w.purchase(
                status=status, decision="REQUIRE_HUMAN_APPROVAL",
                reason_codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
                "purchase_requests_status_valid")  # fmt: skip
        migrator.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_every_m5_check_constraint_has_a_rejection_case(migrator: psycopg.Connection) -> None:
    declared = {
        str(r[0])
        for r in migrator.execute(
            "SELECT k.conname FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
            " WHERE k.contype = 'c' AND c.relname IN ('authorization_grants', 'execution_attempts')"
        )
    }
    cases = {c for c, _ in GRANT_INSERT_CASES + EXECUTION_INSERT_CASES}
    cases |= {c for c, _, _ in GRANT_UPDATE_CASES + EXECUTION_UPDATE_CASES}
    # Their own tests: the triggers out of the way, and twenty-one dispatches.
    cases |= {
        "authorization_grants_status_valid",
        "execution_attempts_status_valid",
        "execution_attempts_attempt_count_range",
    }
    assert declared == cases


def test_the_m5_decision_status_rule(migrator: psycopg.Connection) -> None:
    # ADR-127: DENY is always DENIED; AUTHORIZE is anything but pending; REQUIRE_HUMAN_APPROVAL
    # is anything. The trigger (which allows only the creation pairs on insert) is disabled.
    with migrator.transaction(force_rollback=True):
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests DISABLE TRIGGER purchase_requests_forbid_reopen"
        )
        w = _build_world(migrator)
        for status in ("APPROVED", "DENIED", "AUTHORIZED", "EXECUTING", "SUCCEEDED", "FAILED",
                       "EXPIRED", "CANCELLED"):  # fmt: skip
            _insert(migrator, "purchase_requests", w.purchase(status=status, updated_at=NOW + TTL))
        _insert_rejected(migrator, "purchase_requests", w.purchase(status="PENDING_APPROVAL"),
                         "purchase_requests_decision_status")  # fmt: skip
        for status in ("APPROVED", "AUTHORIZED", "CANCELLED", "SUCCEEDED"):
            _insert_rejected(migrator, "purchase_requests", w.purchase(
                status=status, decision="DENY", reason_codes=["MERCHANT_BLOCKED"],
                expires_at=None), "purchase_requests_decision_status")  # fmt: skip
        migrator.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_the_widened_scopes_check(world: World) -> None:
    def credential(scopes: Any) -> Row:
        return {"id": _id(), "tenant_id": world.tenant_id,
                "agent_id": _agent(world.conn, world.tenant_id),
                "credential_hash": uuid.uuid4().bytes * 2, "hash_key_id": "local",
                "scopes": scopes, "replaces_credential_id": None, "created_at": NOW,
                "expires_at": NOW + timedelta(days=90), "revoked_at": None,
                "revocation_reason": None, "last_used_at": None}  # fmt: skip

    for scopes in (["execution:create", "execution:read", "purchase:create", "purchase:read"],
                   ["execution:read"], ["execution:create", "purchase:create"]):  # fmt: skip
        _insert(world.conn, "agent_credentials", credential(scopes))
    for scopes in (["execution:write"], ["Execution:create"], ["grant:create"]):
        _insert_rejected(world.conn, "agent_credentials", credential(scopes),
                         "agent_credentials_scopes_valid")  # fmt: skip


# ---- idempotency records (ADR-126) -----------------------------------------------------------


def _execution_record(w: World, resource_id: uuid.UUID, **overrides: Any) -> Row:
    row: Row = {"id": _id(), "tenant_id": w.tenant_id, "agent_id": w.agent_id,
                "human_principal_id": None, "operation": "execution.create",
                "idempotency_key": f"exec-{uuid.uuid4().hex[:12]}",
                "request_hash": b"\x05" * 32, "resource_id": resource_id,
                "response_status": 202, "response_body": b'{"execution_id":"x"}',
                "created_at": NOW, "expires_at": NOW + timedelta(hours=24)}  # fmt: skip
    return row | overrides


def test_execution_idempotency_records(world: World) -> None:
    purchase = world.add_purchase()
    # Claimed (no response yet), then completed with 202.
    claimed = _execution_record(world, purchase["id"], response_status=None, response_body=None)
    _insert(world.conn, "idempotency_records", claimed)
    assert _update(world.conn, "idempotency_records", claimed["id"],
                   "response_status = 202, response_body = %s", (b"{}",)) == 1  # fmt: skip
    _insert(world.conn, "idempotency_records", _execution_record(world, purchase["id"]))
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
    world.conn.execute("SET CONSTRAINTS ALL DEFERRED")
    cases: list[tuple[str, dict[str, Any]]] = [
        ("idempotency_records_operation_valid", {"operation": "execution.read"}),
        ("idempotency_records_principal_shape",
         {"agent_id": None, "human_principal_id": world.approver_id}),
        ("idempotency_records_principal_shape", {"human_principal_id": world.approver_id}),
        ("idempotency_records_response_status_valid", {"response_status": 201}),
        ("idempotency_records_response_status_valid", {"response_status": 200}),
        ("idempotency_records_key_format", {"idempotency_key": "retry-grt_abc"}),
        ("idempotency_records_key_format", {"idempotency_key": "GRT_abc"}),
        ("idempotency_records_key_format", {"idempotency_key": "x-agp_abc"}),
    ]  # fmt: skip
    for constraint, overrides in cases:
        _insert_rejected(world.conn, "idempotency_records",
                         _execution_record(world, purchase["id"], **overrides),
                         constraint)  # fmt: skip
    # 202 is the execution operation's status only.
    _insert_rejected(world.conn, "idempotency_records",
                     _execution_record(world, purchase["id"], operation="purchase_request.create"),
                     "idempotency_records_response_status_valid")  # fmt: skip
    # "grt" without the separator is an ordinary key.
    _insert(world.conn, "idempotency_records",
            _execution_record(world, purchase["id"], idempotency_key="grt.retry-1"))  # fmt: skip


def test_an_execution_record_points_at_a_purchase_of_the_same_agent(world: World) -> None:
    other = world.add_purchase(
        agent_id=world.other_agent_id, policy_version_id=world.other_version_id
    )
    with pytest.raises(errors.ForeignKeyViolation) as caught, world.conn.transaction():
        _insert(world.conn, "idempotency_records", _execution_record(world, other["id"]))
        world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
    assert caught.value.diag.constraint_name == "idempotency_records_resource_fkey"


def test_one_execution_key_per_agent_operation_and_key(world: World) -> None:
    purchase = world.add_purchase()
    record = _execution_record(world, purchase["id"])
    _insert(world.conn, "idempotency_records", record)
    _insert_rejected(world.conn, "idempotency_records",
                     _execution_record(world, purchase["id"],
                                       idempotency_key=record["idempotency_key"]),
                     "idempotency_records_scope_key", errors.UniqueViolation)  # fmt: skip
    # The same key under purchase_request.create is a different scope.
    _insert(world.conn, "idempotency_records", _execution_record(
        world, purchase["id"], idempotency_key=record["idempotency_key"],
        operation="purchase_request.create", response_status=201))  # fmt: skip


# ---- the grt_ backstops (§19.15, ADR-120) ----------------------------------------------------


def test_every_agp_backstop_also_refuses_grt_in_any_case(world: World) -> None:
    purchase = world.add_purchase()
    world.move(purchase["id"], "AUTHORIZED")
    conn = world.conn
    for name in ("my-grt_agent", "GRT_x", "a Grt_b"):
        _insert_rejected(conn, "tenants", {"id": _id(), "name": name, "status": "ACTIVE",
                                           "created_at": NOW},
                         "tenants_name_no_credential")  # fmt: skip
        _insert_rejected(conn, "agents", {"id": _id(), "tenant_id": world.tenant_id,
                                          "name": name, "status": "ACTIVE", "created_at": NOW,
                                          "updated_at": NOW, "revoked_at": None},
                         "agents_name_no_credential")  # fmt: skip
    _insert_rejected(conn, "purchase_requests", world.purchase(purpose="Pay grt_abc"),
                     "purchase_requests_purpose_valid")  # fmt: skip
    _insert_rejected(conn, "purchase_requests", world.purchase(description="see GRT_xyz"),
                     "purchase_requests_description_valid")  # fmt: skip
    pending = world.add_purchase(status="PENDING_APPROVAL", decision="REQUIRE_HUMAN_APPROVAL",
                                 reason_codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"])  # fmt: skip
    approval: Row = {"id": _id(), "tenant_id": world.tenant_id, "agent_id": world.agent_id,
                     "purchase_request_id": pending["id"], "approver_id": world.approver_id,
                     "action": "DENY", "outcome": "DENIED", "note": "token grt_abc",
                     "revalidation_decision": None, "revalidation_reason_codes": None,
                     "revalidation_policy_version_id": None,
                     "decided_at": NOW + TICK}  # fmt: skip
    _insert_rejected(conn, "approvals", approval, "approvals_note_valid")
    audit: Row = {"id": _id(), "tenant_id": world.tenant_id, "created_at": NOW,
                  "actor_type": "operator", "actor_id": None, "action": "tenant.created",
                  "resource_type": "tenant", "resource_id": world.tenant_id,
                  "correlation_id": "req-grt_1", "metadata": Jsonb({})}  # fmt: skip
    _insert_rejected(conn, "audit_events", audit, "audit_events_correlation_id_format")
    event: Row = {"id": _id(), "created_at": NOW, "reason": "unknown_credential",
                  "principal_type": None, "credential_id": None, "human_issuer": None,
                  "human_subject": None, "request_method": "POST",
                  "request_path": "/v1/purchase-requests", "client_address": None,
                  "correlation_id": "corr-1"}  # fmt: skip
    _insert_rejected(conn, "security_events", event | {"correlation_id": "corr-GRT_1"},
                     "security_events_correlation_id_format")  # fmt: skip
    _insert_rejected(conn, "security_events", event | {"request_path": "/v1/x/Grt_abc"},
                     "security_events_path_no_credential")  # fmt: skip
    # agp_ is still refused, and the bare letters without the separator are ordinary text.
    _insert_rejected(conn, "security_events", event | {"request_path": "/v1/agp_x"},
                     "security_events_path_no_credential")  # fmt: skip
    _insert(conn, "security_events", event | {"request_path": "/v1/grt-x/agp"})
    _insert(conn, "audit_events", audit | {"correlation_id": "req-grt.1"})
    _insert(conn, "purchase_requests", world.purchase(purpose="grt and agp are fine"))
    _insert(conn, "approvals", approval | {"note": "grt ok"})
    world.move(pending["id"], "DENIED")
    conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_audit_rows_may_name_a_grant_or_an_execution(world: World) -> None:
    """ADR-137: an R17 record on a grant or execution path names the kind it did not find. The
    log has no FK to the rows it describes, so an unknown ID is storable."""
    conn = world.conn
    audit: Row = {"id": _id(), "tenant_id": world.tenant_id, "created_at": NOW,
                  "actor_type": "agent", "actor_id": world.agent_id,
                  "action": "resource.not_found", "resource_type": "authorization_grant",
                  "resource_id": _id(), "correlation_id": "corr-1",
                  "metadata": Jsonb({"requested_id_valid": True})}  # fmt: skip
    _insert(conn, "audit_events", audit)
    _insert(conn, "audit_events", audit | {"id": _id(), "resource_type": "execution_attempt"})
    for near_miss in ("execution", "authorization_grants", "grant", "Execution_attempt"):
        _insert_rejected(conn, "audit_events", audit | {"id": _id(), "resource_type": near_miss},
                         "audit_events_resource_type_valid")  # fmt: skip


# ---- unique constraints ----------------------------------------------------------------------


def test_one_grant_per_purchase_and_one_hash_per_grant(world: World) -> None:
    grant = world.add_grant()
    same_purchase = {k: grant[k] for k in ("tenant_id", "agent_id", "merchant_id",
                                           "amount_minor", "currency")}  # fmt: skip
    same_purchase["id"] = grant["purchase_request_id"]
    _insert_rejected(world.conn, "authorization_grants", world.grant(same_purchase),
                     "authorization_grants_purchase_key", errors.UniqueViolation)  # fmt: skip
    other = world.add_purchase()
    _insert_rejected(world.conn, "authorization_grants",
                     world.grant(other, grant_hash=grant["grant_hash"]),
                     "authorization_grants_grant_hash_key", errors.UniqueViolation)  # fmt: skip


def test_one_execution_per_grant(world: World) -> None:
    execution = world.add_execution()
    grant = {"id": execution["grant_id"]} | {
        k: execution[k] for k in ("tenant_id", "agent_id", "purchase_request_id", "merchant_id",
                                  "amount_minor", "currency")}  # fmt: skip
    _insert_rejected(world.conn, "execution_attempts", world.execution(grant),
                     "execution_attempts_grant_key", errors.UniqueViolation)  # fmt: skip


def test_one_execution_per_purchase_on_its_own(migrator: psycopg.Connection) -> None:
    # authorization_grants_purchase_key already stops a second grant; drop it (rolled back) to
    # prove execution_attempts_purchase_key on its own.
    with migrator.transaction(force_rollback=True):
        migrator.execute("ALTER TABLE agentpay.authorization_grants"
                         " DROP CONSTRAINT authorization_grants_purchase_key")  # fmt: skip
        w = _build_world(migrator)
        purchase = w.add_purchase()
        first, second = w.grant(purchase), w.grant(purchase)
        _insert(migrator, "authorization_grants", first)
        _insert(migrator, "authorization_grants", second)
        _insert(migrator, "execution_attempts", w.execution(first))
        _insert_rejected(migrator, "execution_attempts", w.execution(second),
                         "execution_attempts_purchase_key", errors.UniqueViolation)  # fmt: skip


def test_the_m5_unique_keys_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint"
        " WHERE contype = 'u' AND conname IN ('purchase_requests_grant_target_key',"
        " 'authorization_grants_purchase_key', 'authorization_grants_grant_hash_key',"
        " 'authorization_grants_binding_key', 'execution_attempts_grant_key',"
        " 'execution_attempts_purchase_key') ORDER BY 1"
    ).fetchall()
    assert rows == [
        ("authorization_grants_binding_key", "UNIQUE (tenant_id, agent_id, purchase_request_id,"
         " id, merchant_id, currency, amount_minor)"),
        ("authorization_grants_grant_hash_key", "UNIQUE (grant_hash)"),
        ("authorization_grants_purchase_key", "UNIQUE (purchase_request_id)"),
        ("execution_attempts_grant_key", "UNIQUE (grant_id)"),
        ("execution_attempts_purchase_key", "UNIQUE (purchase_request_id)"),
        ("purchase_requests_grant_target_key", "UNIQUE (tenant_id, agent_id, id, merchant_id,"
         " currency, amount_minor)"),
    ]  # fmt: skip


# ---- foreign keys ----------------------------------------------------------------------------

BINDING_MISMATCHES: list[dict[str, Any]] = [
    {"merchant_id": "other-shop"},
    {"amount_minor": 30_001},
    {"currency": "USD"},
    {"agent_id": "other"},
    {"tenant_id": "foreign"},
    {"purchase_request_id": "missing"},
]


def _resolve(w: World, overrides: dict[str, Any]) -> dict[str, Any]:
    special = {"other": w.other_agent_id, "foreign": w.foreign_tenant_id, "missing": _id()}
    return {k: special.get(v, v) if isinstance(v, str) else v for k, v in overrides.items()}


@pytest.mark.parametrize("mismatch", BINDING_MISMATCHES)
def test_a_grant_binds_exactly_its_purchase(world: World, mismatch: dict[str, Any]) -> None:
    purchase = world.add_purchase()
    _insert_rejected(world.conn, "authorization_grants",
                     world.grant(purchase, **_resolve(world, mismatch)),
                     "authorization_grants_purchase_fkey", errors.ForeignKeyViolation)  # fmt: skip


@pytest.mark.parametrize("mismatch", [*BINDING_MISMATCHES, {"grant_id": "missing"}])
def test_an_execution_binds_exactly_its_grant(world: World, mismatch: dict[str, Any]) -> None:
    grant = world.add_grant()
    _insert_rejected(world.conn, "execution_attempts",
                     world.execution(grant, **_resolve(world, mismatch)),
                     "execution_attempts_grant_fkey", errors.ForeignKeyViolation)  # fmt: skip


def test_the_m5_foreign_keys_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT c.relname, k.conname, pg_get_constraintdef(k.oid) FROM pg_catalog.pg_constraint k"
        " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid WHERE k.contype = 'f'"
        " AND c.relname IN ('authorization_grants', 'execution_attempts') ORDER BY 1, 2"
    ).fetchall()
    assert rows == [
        ("authorization_grants", "authorization_grants_purchase_fkey",
         "FOREIGN KEY (tenant_id, agent_id, purchase_request_id, merchant_id, currency,"
         " amount_minor) REFERENCES agentpay.purchase_requests(tenant_id, agent_id, id,"
         " merchant_id, currency, amount_minor) ON DELETE RESTRICT"),
        ("execution_attempts", "execution_attempts_grant_fkey",
         "FOREIGN KEY (tenant_id, agent_id, purchase_request_id, grant_id, merchant_id,"
         " currency, amount_minor) REFERENCES agentpay.authorization_grants(tenant_id, agent_id,"
         " purchase_request_id, id, merchant_id, currency, amount_minor) ON DELETE RESTRICT"),
    ]  # fmt: skip


def test_the_m5_indexes_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname = %s"
        " AND (tablename IN ('authorization_grants', 'execution_attempts')"
        " OR indexname IN ('purchase_requests_open_expiry_idx',"
        " 'purchase_requests_grant_target_key'))"
        # M6 (083e20abea67; ADR-144, ADR-147) adds this one to execution_attempts;
        # test_m6_schema.py::test_the_m6_indexes_are_exactly_these asserts it exactly.
        " AND indexname <> 'execution_attempts_reconciliation_idx' ORDER BY 1",
        (SCHEMA,),
    ).fetchall()
    assert [r[0] for r in rows] == [
        "authorization_grants_binding_key",
        "authorization_grants_grant_hash_key",
        "authorization_grants_pkey",
        "authorization_grants_purchase_key",
        "execution_attempts_dispatch_idx",
        "execution_attempts_grant_key",
        "execution_attempts_pkey",
        "execution_attempts_purchase_key",
        "purchase_requests_grant_target_key",
        "purchase_requests_open_expiry_idx",
    ]
    definitions = {str(name): str(definition) for name, definition in rows}
    assert definitions["execution_attempts_dispatch_idx"] == (
        "CREATE INDEX execution_attempts_dispatch_idx ON agentpay.execution_attempts USING btree"
        " (next_attempt_at, id) WHERE (status = 'PENDING'::text)"
    )
    assert definitions["purchase_requests_open_expiry_idx"] == (
        "CREATE INDEX purchase_requests_open_expiry_idx ON agentpay.purchase_requests USING"
        " btree (expires_at, id) WHERE (status = ANY (ARRAY['PENDING_APPROVAL'::text,"
        " 'APPROVED'::text, 'AUTHORIZED'::text]))"
    )


# ---- the purchase-request trigger, M5 body (ADR-127) -----------------------------------------

# (path of statuses from APPROVED): every M5 transition is reached by some path.
LEGAL_PATHS = [
    ("AUTHORIZED", "EXECUTING", "SUCCEEDED"),
    ("AUTHORIZED", "EXECUTING", "FAILED"),
    ("AUTHORIZED", "DENIED"),
    ("AUTHORIZED", "CANCELLED"),
    ("AUTHORIZED", "EXPIRED"),
    ("DENIED",),
    ("CANCELLED",),
    ("EXPIRED",),
]


def _walk(w: World, path: tuple[str, ...]) -> uuid.UUID:
    purchase = w.add_purchase()
    for step, status in enumerate(path, start=1):
        # EXPIRED needs updated_at at the deadline (purchase_requests_expiry_not_early).
        w.move(purchase["id"], status, NOW + TTL if status == "EXPIRED" else NOW + step * TICK)
    request_id: uuid.UUID = purchase["id"]
    return request_id


@pytest.mark.parametrize("path", LEGAL_PATHS)
def test_every_m5_request_transition_is_allowed(world: World, path: tuple[str, ...]) -> None:
    _walk(world, path)


@pytest.mark.parametrize("path", LEGAL_PATHS)
def test_every_m5_request_transition_is_allowed_for_the_owner(
    owner_world: World, path: tuple[str, ...]
) -> None:
    _walk(owner_world, path)


# (path to the open state, refused next status).
ILLEGAL_MOVES = [
    ((), "EXECUTING"),
    ((), "SUCCEEDED"),
    ((), "FAILED"),
    ((), "PENDING_APPROVAL"),
    (("AUTHORIZED",), "AUTHORIZED"),
    (("AUTHORIZED",), "APPROVED"),
    (("AUTHORIZED",), "PENDING_APPROVAL"),
    (("AUTHORIZED",), "SUCCEEDED"),
    (("AUTHORIZED",), "FAILED"),
    (("AUTHORIZED", "EXECUTING"), "EXECUTING"),
    (("AUTHORIZED", "EXECUTING"), "EXPIRED"),
    (("AUTHORIZED", "EXECUTING"), "DENIED"),
    (("AUTHORIZED", "EXECUTING"), "CANCELLED"),
    (("AUTHORIZED", "EXECUTING"), "AUTHORIZED"),
    (("AUTHORIZED", "EXECUTING"), "APPROVED"),
]


@pytest.mark.parametrize(("path", "status"), ILLEGAL_MOVES)
def test_an_open_request_moves_only_by_an_m5_transition(
    world: World, path: tuple[str, ...], status: str
) -> None:
    request_id = _walk(world, path)
    _refused(world.conn, "purchase_requests", request_id, "purchase_requests_transition",
             "status = %s, updated_at = %s", (status, NOW + TTL))  # fmt: skip


@pytest.mark.parametrize(("path", "status"), ILLEGAL_MOVES)
def test_an_open_request_moves_only_by_an_m5_transition_for_the_owner_too(
    owner_world: World, path: tuple[str, ...], status: str
) -> None:
    request_id = _walk(owner_world, path)
    _refused(owner_world.conn, "purchase_requests", request_id, "purchase_requests_transition",
             "status = %s, updated_at = %s", (status, NOW + TTL))  # fmt: skip


@pytest.mark.parametrize("path", [p for p in LEGAL_PATHS if p[-1] != "EXPIRED"] + [("EXPIRED",)])
def test_an_m5_terminal_request_never_changes(world: World, path: tuple[str, ...]) -> None:
    request_id = _walk(world, path)
    for assignment in ("status = 'AUTHORIZED'", "status = 'EXECUTING'", "status = status",
                       "updated_at = updated_at + interval '1 second'"):  # fmt: skip
        _refused(world.conn, "purchase_requests", request_id, "purchase_requests_terminal",
                 assignment)  # fmt: skip


def test_a_request_is_still_born_only_in_its_creation_pair(world: World) -> None:
    for status in ("AUTHORIZED", "EXECUTING", "SUCCEEDED", "FAILED", "CANCELLED"):
        _insert_rejected(world.conn, "purchase_requests",
                         world.purchase(status=status, updated_at=NOW + TTL),
                         "purchase_requests_created_status")  # fmt: skip


# ---- the grant trigger (GR-3, F-91) ----------------------------------------------------------


def _grant_cases(w: World) -> None:
    conn = w.conn
    params: tuple[Any, ...]
    for status in ("CLAIMED", "CONSUMED", "REVOKED", "EXPIRED"):
        purchase = w.add_purchase()
        _insert_rejected(conn, "authorization_grants",
                         w.grant(purchase, status=status, claimed_at=NOW + TICK,
                                 closed_at=NOW + GRANT_TTL),
                         "authorization_grants_created_issued")  # fmt: skip
    # Legal: re-key (with or without a new key ID), ISSUED -> CLAIMED -> CONSUMED.
    grant = w.add_grant()
    for assignment, params in (("grant_hash = %s", (b"\x0a" * 32,)),
                               ("grant_hash = %s, hash_key_id = 'next', updated_at = %s",
                                (b"\x0b" * 32, NOW + TICK)),
                               ("status = 'CLAIMED', claimed_at = %s", (NOW + TICK,)),
                               ("status = 'CONSUMED', closed_at = %s", (NOW + TTL,))):  # fmt: skip
        assert _update(conn, "authorization_grants", grant["id"], assignment, params) == 1
    # Illegal on an ISSUED grant.
    issued = w.add_grant()
    for assignment, params in (
        ("updated_at = %s", (NOW + TICK,)),
        ("status = status", ()),
        ("hash_key_id = 'next'", ()),
        ("grant_hash = grant_hash", ()),
        ("status = 'CONSUMED', claimed_at = %s, closed_at = %s", (NOW + TICK, NOW + TTL)),
        ("status = 'CLAIMED', claimed_at = %s, grant_hash = %s", (NOW + TICK, b"\x0c" * 32)),
        ("status = 'REVOKED', closed_at = %s, hash_key_id = 'next'", (NOW + TICK,)),
        ("status = 'EXPIRED', closed_at = %s, grant_hash = %s", (NOW + TTL, b"\x0d" * 32)),
    ):
        _refused(conn, "authorization_grants", issued["id"], "authorization_grants_transition",
                 assignment, params)  # fmt: skip
    # Illegal on a CLAIMED grant: no re-key, no revoke, no expiry, no way back.
    claimed = w.add_grant()
    assert _update(conn, "authorization_grants", claimed["id"],
                   "status = 'CLAIMED', claimed_at = %s", (NOW + TICK,)) == 1  # fmt: skip
    for assignment, params in (
        ("grant_hash = %s", (b"\x0e" * 32,)),
        ("hash_key_id = 'next'", ()),
        ("updated_at = %s", (NOW + TTL,)),
        ("status = 'ISSUED', claimed_at = NULL", ()),
        ("status = 'REVOKED', closed_at = %s", (NOW + TTL,)),
        ("status = 'EXPIRED', closed_at = %s", (NOW + TTL,)),
        ("status = 'CONSUMED', closed_at = %s, grant_hash = %s", (NOW + TTL, b"\x0f" * 32)),
    ):
        _refused(conn, "authorization_grants", claimed["id"], "authorization_grants_transition",
                 assignment, params)  # fmt: skip
    # Terminal rows never change.
    for terminal, closed in (("REVOKED", NOW + TICK), ("EXPIRED", NOW + GRANT_TTL)):
        row = w.add_grant()
        assert _update(conn, "authorization_grants", row["id"],
                       "status = %s, closed_at = %s", (terminal, closed)) == 1  # fmt: skip
        for assignment, params in (("status = 'ISSUED', closed_at = NULL", ()),
                                   ("grant_hash = %s", (b"\x10" * 32,)),
                                   ("updated_at = %s", (NOW + TTL,)),
                                   ("status = status", ())):  # fmt: skip
            _refused(conn, "authorization_grants", row["id"], "authorization_grants_terminal",
                     assignment, params)  # fmt: skip
    for assignment, params in (("status = 'CLAIMED', closed_at = NULL", ()),
                               ("closed_at = %s", (NOW + 2 * TTL,))):  # fmt: skip
        _refused(conn, "authorization_grants", grant["id"], "authorization_grants_terminal",
                 assignment, params)  # fmt: skip


def test_the_grant_trigger(world: World) -> None:
    _grant_cases(world)


def test_the_grant_trigger_binds_the_table_owner_too(owner_world: World) -> None:
    _grant_cases(owner_world)
    # Columns the application cannot write are frozen for the owner while the grant is open.
    issued = owner_world.add_grant()
    for assignment, params in (("expires_at = %s", (NOW + timedelta(minutes=1),)),
                               ("amount_minor = 1", ()),
                               ("created_at = %s", (NOW - TICK,))):  # fmt: skip
        _refused(owner_world.conn, "authorization_grants", issued["id"],
                 "authorization_grants_transition", assignment, params)  # fmt: skip


# ---- the execution trigger (EX-3, F-91) ------------------------------------------------------


def _execution_cases(w: World) -> None:
    conn = w.conn
    grant = w.add_grant()
    for overrides in ({"status": "SUCCEEDED", "attempt_count": 1,
                       "simulator_reference": SIM_REFERENCE, "result_recorded_at": NOW,
                       "completed_at": NOW + TTL},
                      {"attempt_count": 1},
                      {"attempt_count": 1, "lease_expires_at": NOW + TICK},
                      {"outcome_uncertain": True},
                      {"last_error_code": "TIMEOUT"}):  # fmt: skip
        _insert_rejected(conn, "execution_attempts", w.execution(grant, **overrides),
                         "execution_attempts_created_pending")  # fmt: skip
    execution = w.add_execution()
    for assignment in ("attempt_count = 2", "attempt_count = attempt_count + 5"):
        _refused(conn, "execution_attempts", execution["id"],
                 "execution_attempts_dispatch_monotonic", assignment)  # fmt: skip
    assert _update(conn, "execution_attempts", execution["id"],
                   "attempt_count = 1, outcome_uncertain = true") == 1  # fmt: skip
    for assignment in ("attempt_count = 0", "outcome_uncertain = false", "attempt_count = 3"):
        _refused(conn, "execution_attempts", execution["id"],
                 "execution_attempts_dispatch_monotonic", assignment)  # fmt: skip
    # Terminal, RECONCILIATION_REQUIRED included (no exit in M5, ADR-119).
    finals = (
        "status = 'SUCCEEDED', simulator_reference = %s, result_recorded_at = %s,"
        " completed_at = %s, outcome_uncertain = false",
        "status = 'FAILED', failure_code = 'MERCHANT_DECLINED', completed_at = %s",
        "status = 'RECONCILIATION_REQUIRED', outcome_uncertain = true",
    )
    params_for = {0: (SIM_REFERENCE, NOW, NOW + TTL), 1: (NOW + TTL,), 2: ()}
    for index, final in enumerate(finals):
        row = w.add_execution()
        assert _update(conn, "execution_attempts", row["id"], "attempt_count = 1, " + final,
                       params_for[index]) == 1  # fmt: skip
        for assignment in ("status = 'PENDING'", "status = status",
                           "attempt_count = attempt_count + 1",
                           "updated_at = updated_at + interval '1 second'",
                           "next_attempt_at = next_attempt_at"):  # fmt: skip
            _refused(conn, "execution_attempts", row["id"], "execution_attempts_terminal",
                     assignment)  # fmt: skip


def test_the_execution_trigger(world: World) -> None:
    _execution_cases(world)


def test_the_execution_trigger_binds_the_table_owner_too(owner_world: World) -> None:
    _execution_cases(owner_world)


def test_the_m5_triggers_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT c.relname, t.tgname, pg_get_triggerdef(t.oid), t.tgenabled"
        " FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid"
        " WHERE c.relname IN ('authorization_grants', 'execution_attempts',"
        " 'purchase_requests') AND NOT t.tgisinternal ORDER BY 1"
    ).fetchall()
    assert rows == [
        ("authorization_grants", "authorization_grants_forbid_reopen",
         "CREATE TRIGGER authorization_grants_forbid_reopen BEFORE INSERT OR UPDATE"
         " ON agentpay.authorization_grants FOR EACH ROW"
         " EXECUTE FUNCTION agentpay.forbid_grant_reopen()", "O"),
        ("execution_attempts", "execution_attempts_forbid_reopen",
         "CREATE TRIGGER execution_attempts_forbid_reopen BEFORE INSERT OR UPDATE"
         " ON agentpay.execution_attempts FOR EACH ROW"
         " EXECUTE FUNCTION agentpay.forbid_execution_reopen()", "O"),
        ("purchase_requests", "purchase_requests_forbid_reopen",
         "CREATE TRIGGER purchase_requests_forbid_reopen BEFORE INSERT OR UPDATE"
         " ON agentpay.purchase_requests FOR EACH ROW"
         " EXECUTE FUNCTION agentpay.forbid_purchase_request_reopen()", "O"),
    ]  # fmt: skip


@pytest.mark.parametrize(
    "function",
    [
        "agentpay.forbid_grant_reopen()",
        "agentpay.forbid_execution_reopen()",
        "agentpay.forbid_purchase_request_reopen()",
    ],
)
def test_nobody_but_the_owner_can_execute_the_trigger_functions(
    migrator: psycopg.Connection, function: str
) -> None:
    row = migrator.execute(
        "SELECT p.proacl::text, pg_get_userbyid(p.proowner), p.prosecdef,"
        " has_function_privilege('public', p.oid, 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_catalog.pg_proc p WHERE p.oid = %s::regprocedure",
        (APP_ROLE, function),
    ).fetchone()
    assert row == (f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}", MIGRATION_ROLE, False, False, False)


# ---- privileges (DATA_MODEL §19.5) -----------------------------------------------------------

UPDATABLE_COLUMNS: dict[str, set[str]] = {
    "authorization_grants": {"grant_hash", "hash_key_id", "status", "claimed_at", "closed_at",
                             "updated_at"},
    "execution_attempts": {"status", "attempt_count", "next_attempt_at", "lease_expires_at",
                           "outcome_uncertain", "last_error_code", "failure_code",
                           "simulator_reference", "result_recorded_at", "updated_at",
                           "completed_at"},
}  # fmt: skip


@pytest.mark.parametrize("table", sorted(UPDATABLE_COLUMNS))
def test_application_role_privileges_are_exactly_data_model_section_19_5(
    migrator: psycopg.Connection, table: str
) -> None:
    qualified = f"{SCHEMA}.{table}"
    privileges = migrator.execute(
        "SELECT has_table_privilege(%(r)s, %(t)s, 'SELECT'),"
        " has_table_privilege(%(r)s, %(t)s, 'INSERT'),"
        " has_table_privilege(%(r)s, %(t)s, 'UPDATE'),"
        " has_table_privilege(%(r)s, %(t)s, 'DELETE'),"
        " has_table_privilege(%(r)s, %(t)s, 'TRUNCATE'),"
        " has_table_privilege(%(r)s, %(t)s, 'REFERENCES'),"
        " has_table_privilege(%(r)s, %(t)s, 'TRIGGER')",
        {"r": APP_ROLE, "t": qualified},
    ).fetchone()
    assert privileges == (True, True, False, False, False, False, False)
    updatable = {
        str(r[0])
        for r in migrator.execute(
            "SELECT attname FROM pg_catalog.pg_attribute"
            " WHERE attrelid = %(t)s::regclass AND attnum > 0 AND NOT attisdropped"
            " AND has_column_privilege(%(r)s, attrelid, attnum, 'UPDATE')",
            {"r": APP_ROLE, "t": qualified},
        )
    }
    assert updatable == UPDATABLE_COLUMNS[table]


def _columns(conn: psycopg.Connection, table: str) -> list[str]:
    return [
        str(r[0])
        for r in conn.execute(
            "SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid = %s::regclass"
            " AND attnum > 0 AND NOT attisdropped ORDER BY attnum",
            (f"{SCHEMA}.{table}",),
        )
    ]


def test_application_role_cannot_change_the_binding_or_delete(world: World) -> None:
    execution = world.add_execution()
    rows = {"authorization_grants": execution["grant_id"], "execution_attempts": execution["id"]}
    for table, row_id in rows.items():
        others = [c for c in _columns(world.conn, table) if c not in UPDATABLE_COLUMNS[table]]
        assert {"id", "tenant_id", "agent_id", "purchase_request_id", "merchant_id",
                "amount_minor", "currency", "created_at"} <= set(others)  # fmt: skip
        assert len(others) == {"authorization_grants": 9, "execution_attempts": 9}[table]
        for column in others:
            _denied(
                world.conn,
                sql.SQL("UPDATE {} SET {} = {} WHERE id = %s").format(
                    _table(table), sql.Identifier(column), sql.Identifier(column)
                ),
                (row_id,),
            )
        _denied(world.conn, sql.SQL("DELETE FROM {} WHERE id = %s").format(_table(table)),
                (row_id,))  # fmt: skip
        _denied(world.conn, sql.SQL("TRUNCATE {}").format(_table(table)))
        # The UPDATE column grant is what allows FOR UPDATE (§19.5).
        locked = world.conn.execute(
            sql.SQL("SELECT id FROM {} WHERE id = %s FOR UPDATE NOWAIT").format(_table(table)),
            (row_id,),
        ).fetchone()
        assert locked == (row_id,)
    assert "expires_at" in _columns(world.conn, "authorization_grants")
