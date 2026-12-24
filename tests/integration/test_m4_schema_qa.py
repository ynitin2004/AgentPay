"""QA for M4-03: the M4 revision (69a91957fb9a) against DATA_MODEL §18.3-§18.5, independently.

Written from the spec (§18.2 AP-1..AP-10, §18.3 DDL, §18.4 trigger, §18.5 grants, ADR-105..110),
not from the developer's test_m4_schema.py / test_m4_migration.py; it shares only the harness in
conftest.py. Writes run as ``agentpay_app`` wherever a privilege could change the outcome, inside
a transaction that is rolled back; the trigger is also probed as the migrator (the table owner).
Probes are plain functions so the mutation tests at the end can run the same probe against a
throwaway database in which the rule under test was dropped, and show that the probe then fails.
"""

from __future__ import annotations

import unicodedata
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.db.schema_revision import KNOWN_SCHEMA_REVISIONS
from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

M4 = "69a91957fb9a"
M3 = "f86fd9327d90"
# The M5 revision follows M4 (DATA_MODEL §19.3); the migration tests below pin M4.
M5 = "3ce4f2d51d45"
# M5's single next revision (DATA_MODEL §20.3).
M6 = "083e20abea67"
# Among M4 states, the one move M5 adds (ADR-127: boundary re-evaluation denies an approved
# request); test_m5_schema.py owns it.
M5_LEGAL = {("APPROVED", "DENIED")}
NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TTL = timedelta(minutes=15)
DUE = NOW + TTL
OPEN = ("PENDING_APPROVAL", "APPROVED")
LEGAL = {
    ("PENDING_APPROVAL", "APPROVED"),
    ("PENDING_APPROVAL", "DENIED"),
    ("PENDING_APPROVAL", "EXPIRED"),
    ("APPROVED", "EXPIRED"),
}
M4_STATUSES = ("DENIED", "PENDING_APPROVAL", "APPROVED", "EXPIRED")
HARD_CODES = (
    "AGENT_SUSPENDED",
    "AGENT_REVOKED",
    "POLICY_EXPIRED",
    "CURRENCY_NOT_SUPPORTED",
    "CURRENCY_NOT_ALLOWED",
    "MERCHANT_BLOCKED",
    "MERCHANT_NOT_ALLOWED",
    "AMOUNT_EXCEEDS_TRANSACTION_MAX",
)
REQUEST_COLUMNS = (
    "id", "tenant_id", "agent_id", "merchant_id", "amount_minor", "currency", "purpose",
    "description", "status", "decision", "reason_codes", "policy_version_id", "policy_snapshot",
    "request_hash", "created_at", "updated_at", "expires_at",
)  # fmt: skip
APPROVAL_COLUMNS = (
    "id", "tenant_id", "agent_id", "purchase_request_id", "approver_id", "action", "outcome",
    "note", "revalidation_decision", "revalidation_reason_codes",
    "revalidation_policy_version_id", "decided_at",
)  # fmt: skip


def _id() -> uuid.UUID:
    return uuid.uuid4()


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    cols = list(row)
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in cols),
            sql.SQL(", ").join(sql.Placeholder(c) for c in cols),
        ),
        dict(row),
    )


def _refused(
    conn: psycopg.Connection,
    action: Callable[[], object],
    constraint: str,
    error: type[psycopg.Error] = errors.CheckViolation,
) -> None:
    with pytest.raises(error) as caught, conn.transaction():
        action()
    assert caught.value.diag.constraint_name == constraint, caught.value


def _accepted(conn: psycopg.Connection, action: Callable[[], object]) -> None:
    with conn.transaction():
        action()


def _move(conn: psycopg.Connection, request_id: uuid.UUID, status: str, at: datetime) -> int:
    return conn.execute(
        "UPDATE agentpay.purchase_requests SET status = %s, updated_at = %s WHERE id = %s",
        (status, at, request_id),
    ).rowcount


# ---- world -----------------------------------------------------------------------------------


@dataclass
class World:
    conn: psycopg.Connection
    tenant: uuid.UUID
    other_tenant: uuid.UUID
    agent: uuid.UUID
    agent2: uuid.UUID
    other_agent: uuid.UUID
    approver: uuid.UUID  # member of tenant
    approver2: uuid.UUID  # member of tenant
    outsider: uuid.UUID  # member of other_tenant
    stranger: uuid.UUID  # a human principal with no membership
    versions: dict[uuid.UUID, uuid.UUID] = field(default_factory=dict)
    m4: bool = True

    def tenant_of(self, agent: uuid.UUID) -> uuid.UUID:
        return self.other_tenant if agent == self.other_agent else self.tenant

    def purchase(
        self, decision: str = "REQUIRE_HUMAN_APPROVAL", agent: uuid.UUID | None = None, **over: Any
    ) -> dict[str, Any]:
        agent = agent or self.agent
        status, reasons = {
            "AUTHORIZE": ("APPROVED", ["WITHIN_POLICY"]),
            "REQUIRE_HUMAN_APPROVAL": ("PENDING_APPROVAL", ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
            "DENY": ("DENIED", ["MERCHANT_BLOCKED"]),
        }[decision]
        row: dict[str, Any] = {
            "id": _id(), "tenant_id": self.tenant_of(agent), "agent_id": agent,
            "merchant_id": "acme", "amount_minor": 250_000, "currency": "INR",
            "purpose": "QA approvals probe", "description": None, "status": status,
            "decision": decision, "reason_codes": reasons,
            "policy_version_id": self.versions[agent], "policy_snapshot": Jsonb({"limits": []}),
            "request_hash": b"\x09" * 32, "created_at": NOW, "updated_at": NOW,
        }  # fmt: skip
        if self.m4:
            row["expires_at"] = None if decision == "DENY" else DUE
        return row | over

    def add(self, row: dict[str, Any]) -> uuid.UUID:
        _insert(self.conn, "purchase_requests", row)
        return uuid.UUID(str(row["id"]))

    def approval(self, request: Mapping[str, Any], **over: Any) -> dict[str, Any]:
        """An APPROVE whose re-evaluation authorised it: the one row that ends APPROVED."""
        row: dict[str, Any] = {
            "id": _id(), "tenant_id": request["tenant_id"], "agent_id": request["agent_id"],
            "purchase_request_id": request["id"], "approver_id": self.approver,
            "action": "APPROVE", "outcome": "APPROVED", "note": None,
            "revalidation_decision": "AUTHORIZE", "revalidation_reason_codes": ["WITHIN_POLICY"],
            "revalidation_policy_version_id": self.versions[request["agent_id"]],
            "decided_at": NOW + timedelta(minutes=1),
        }  # fmt: skip
        return row | over

    def denial(self, request: Mapping[str, Any], **over: Any) -> dict[str, Any]:
        return self.approval(
            request, action="DENY", outcome="DENIED", revalidation_decision=None,
            revalidation_reason_codes=None, revalidation_policy_version_id=None,
        ) | over  # fmt: skip

    def record(
        self,
        operation: str = "approval.approve",
        *,
        human: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        **over: Any,
    ) -> dict[str, Any]:
        human = human or self.approver
        row: dict[str, Any] = {
            "id": _id(), "tenant_id": self.tenant, "agent_id": None,
            "human_principal_id": human, "operation": operation,
            "idempotency_key": f"qa-{_id().hex}", "request_hash": bytes(32),
            "resource_id": resource_id or _id(), "response_status": None, "response_body": None,
            "created_at": NOW, "expires_at": NOW + timedelta(hours=24),
        }  # fmt: skip
        return row | over


def _human(conn: psycopg.Connection, tenant: uuid.UUID | None) -> uuid.UUID:
    human = _id()
    _insert(conn, "human_principals", {"id": human, "issuer": "https://issuer.example.test",
                                       "subject": f"qa-m4-{human.hex}", "created_at": NOW,
                                       "updated_at": NOW})  # fmt: skip
    if tenant is not None:
        _insert(conn, "tenant_memberships", {"id": _id(), "tenant_id": tenant,
                                             "human_principal_id": human, "tenant_admin": False,
                                             "approver": True, "created_at": NOW,
                                             "updated_at": NOW})  # fmt: skip
    return human


def _world(conn: psycopg.Connection, *, m4: bool = True) -> World:
    tenant, other_tenant = _id(), _id()
    for t in (tenant, other_tenant):
        _insert(conn, "tenants", {"id": t, "name": f"qa-m4-{t.hex[:12]}", "status": "ACTIVE",
                                  "created_at": NOW})  # fmt: skip
    approver, approver2 = _human(conn, tenant), _human(conn, tenant)
    outsider, stranger = _human(conn, other_tenant), _human(conn, None)
    agent, agent2, other_agent = _id(), _id(), _id()
    w = World(conn, tenant, other_tenant, agent, agent2, other_agent, approver, approver2,
              outsider, stranger, m4=m4)  # fmt: skip
    for a in (agent, agent2, other_agent):
        t = w.tenant_of(a)
        _insert(conn, "agents", {"id": a, "tenant_id": t, "name": f"qa-m4-{a.hex[:12]}",
                                 "status": "ACTIVE", "created_at": NOW, "updated_at": NOW,
                                 "revoked_at": None})  # fmt: skip
        policy, version = _id(), _id()
        _insert(conn, "spending_policies", {"id": policy, "tenant_id": t, "agent_id": a,
                                            "current_version": 1, "created_at": NOW,
                                            "updated_at": NOW})  # fmt: skip
        _insert(conn, "policy_versions", {"id": version, "tenant_id": t, "agent_id": a,
                                          "policy_id": policy, "version": 1,
                                          "allowed_merchants": ["acme"], "blocked_merchants": [],
                                          "valid_until": None, "content_hash": b"\x01" * 32,
                                          "created_by": approver, "effective_at": NOW,
                                          "created_at": NOW})  # fmt: skip
        w.versions[a] = version
    return w


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    with app.transaction(force_rollback=True):
        yield _world(app)


@pytest.fixture
def owner_world(postgres: PostgresInstance) -> Iterator[World]:
    with postgres.connect_migrator() as m, m.transaction(force_rollback=True):
        yield _world(m)


@pytest.fixture(params=["app", "migrator"])
def any_world(request: pytest.FixtureRequest) -> World:
    world: World = request.getfixturevalue("world" if request.param == "app" else "owner_world")
    return world


# ---- probes (each asserts the schema refuses; reused by the mutation tests) ------------------


def _probe_terminal(w: World) -> None:
    """AP-6: a DENIED (born or decided) or EXPIRED request refuses every UPDATE."""
    c = w.conn
    born_denied = w.add(w.purchase("DENY"))
    decided = w.add(w.purchase())
    assert _move(c, decided, "DENIED", NOW + timedelta(minutes=1)) == 1
    expired = w.add(w.purchase("AUTHORIZE"))
    assert _move(c, expired, "EXPIRED", DUE) == 1
    for request_id, status in ((born_denied, "DENIED"), (decided, "DENIED"),
                               (expired, "EXPIRED")):  # fmt: skip
        for target in M4_STATUSES:
            _refused(c, lambda r=request_id, s=target: _move(c, r, s, DUE + TTL),
                     "purchase_requests_terminal")  # fmt: skip
        # ADR-107: even a write of the stored values, and a write of updated_at alone.
        _refused(c, lambda r=request_id, s=status: c.execute(
            "UPDATE agentpay.purchase_requests SET status = %s WHERE id = %s", (s, r)),
            "purchase_requests_terminal")  # fmt: skip
        _refused(c, lambda r=request_id: c.execute(
            "UPDATE agentpay.purchase_requests SET updated_at = updated_at WHERE id = %s", (r,)),
            "purchase_requests_terminal")  # fmt: skip


def _probe_hard_code_never_approved(w: World) -> None:
    """AP-5: a re-evaluation that names a hard code can never lead to an APPROVED approval."""
    c = w.conn
    for code in HARD_CODES:
        request = w.purchase()
        w.add(request)
        for decision in ("AUTHORIZE", "REQUIRE_HUMAN_APPROVAL"):
            _refused(c, lambda r=request, d=decision, cd=code: _insert(c, "approvals", w.approval(
                r, revalidation_decision=d, revalidation_reason_codes=[cd])),
                "approvals_revalidation_decision_reasons")  # fmt: skip
        # A DENY re-evaluation of it ends DENIED, never APPROVED.
        _refused(c, lambda r=request, cd=code: _insert(c, "approvals", w.approval(
            r, revalidation_decision="DENY", revalidation_reason_codes=[cd])),
            "approvals_outcome_matches_revalidation")  # fmt: skip


def _probe_expiry_presence(w: World) -> None:
    """AP-7: NULL exactly on a DENY."""
    c = w.conn
    for decision in ("AUTHORIZE", "REQUIRE_HUMAN_APPROVAL"):
        _refused(c, lambda d=decision: w.add(w.purchase(d, expires_at=None)),
                 "purchase_requests_expiry_presence")  # fmt: skip
    _refused(c, lambda: w.add(w.purchase("DENY", expires_at=DUE)),
             "purchase_requests_expiry_presence")  # fmt: skip


# ---- the head ---------------------------------------------------------------------------------


def test_m4_follows_m3_and_precedes_the_m5_head(postgres: PostgresInstance) -> None:
    # Was "M4 is the head", then "M5 is the head"; M5 (3ce4f2d51d45) is M4's single next
    # revision and M6 (083e20abea67) is M5's. The chain order is asserted, not which is the head.
    heads = postgres.alembic("heads")
    assert heads.returncode == 0, heads.stderr
    assert heads.stdout.split()[0] == KNOWN_SCHEMA_REVISIONS[-1]
    at = KNOWN_SCHEMA_REVISIONS.index(M3)
    assert KNOWN_SCHEMA_REVISIONS[at : at + 4] == (M3, M4, M5, M6)


# ---- purchase_requests trigger (§18.4) ---------------------------------------------------------


@pytest.mark.parametrize(
    ("decision", "status"),
    [("DENY", "DENIED"), ("REQUIRE_HUMAN_APPROVAL", "PENDING_APPROVAL"), ("AUTHORIZE", "APPROVED")],
)
def test_a_request_is_born_only_in_its_decision_status(
    any_world: World, decision: str, status: str
) -> None:
    w = any_world
    _accepted(w.conn, lambda: w.add(w.purchase(decision)))
    # Never born EXPIRED, even with every CHECK satisfied (updated_at at the deadline).
    if decision != "DENY":
        _refused(w.conn, lambda: w.add(w.purchase(decision, status="EXPIRED", updated_at=DUE)),
                 "purchase_requests_created_status")  # fmt: skip
    for later in ("AUTHORIZED", "SUCCEEDED", "FAILED", "CANCELLED", "EXECUTING"):
        _refused(w.conn, lambda s=later: w.add(w.purchase(decision, status=s)),
                 "purchase_requests_created_status")  # fmt: skip


# QA-M4-03-2: the §18.4 INSERT branch checks the status alone and purchase_requests_decision_status
# lets REQUIRE_HUMAN_APPROVAL be APPROVED or DENIED, so a REQUIRE_HUMAN_APPROVAL request can be
# inserted already APPROVED (or DENIED) with no approval row: the database no longer refuses what
# M2's decision_status_m2 refused at birth. AP-6 says born DENIED/PENDING_APPROVAL/APPROVED, and the
# product rule (AGENTS.md) is that only a human approval moves such a request to APPROVED.
@pytest.mark.parametrize("status", ["APPROVED", "DENIED"])
def test_a_request_needing_approval_is_never_born_decided(world: World, status: str) -> None:
    w = world
    with pytest.raises(errors.CheckViolation), w.conn.transaction():
        w.add(w.purchase("REQUIRE_HUMAN_APPROVAL", status=status))


@pytest.mark.parametrize(("source", "target"), sorted(LEGAL))
def test_the_four_legal_transitions_are_accepted(
    any_world: World, source: str, target: str
) -> None:
    w = any_world
    decision = "AUTHORIZE" if source == "APPROVED" else "REQUIRE_HUMAN_APPROVAL"
    request_id = w.add(w.purchase(decision))
    at = DUE if target == "EXPIRED" else NOW + timedelta(minutes=1)
    assert _move(w.conn, request_id, target, at) == 1
    # An APPROVED reached by approval can still expire (APPROVED -> EXPIRED from either birth).
    if target == "APPROVED":
        assert _move(w.conn, request_id, "EXPIRED", DUE) == 1


@pytest.mark.parametrize(
    ("source", "target"),
    [(s, t) for s in OPEN for t in M4_STATUSES if (s, t) not in LEGAL | M5_LEGAL],
)
def test_every_other_open_transition_is_refused(any_world: World, source: str, target: str) -> None:
    w = any_world
    decision = "AUTHORIZE" if source == "APPROVED" else "REQUIRE_HUMAN_APPROVAL"
    request_id = w.add(w.purchase(decision))
    _refused(w.conn, lambda: _move(w.conn, request_id, target, DUE + TTL),
             "purchase_requests_transition")  # fmt: skip


def test_an_open_request_refuses_a_write_that_is_not_a_transition(any_world: World) -> None:
    w = any_world
    request_id = w.add(w.purchase())
    _refused(w.conn, lambda: w.conn.execute(
        "UPDATE agentpay.purchase_requests SET updated_at = %s WHERE id = %s",
        (NOW + timedelta(minutes=1), request_id)), "purchase_requests_transition")  # fmt: skip


def test_the_owner_cannot_rewrite_an_open_or_terminal_request(owner_world: World) -> None:
    w = owner_world
    open_id = w.add(w.purchase())
    for assignment, value in (("expires_at = %s", DUE + TTL), ("amount_minor = %s", 1),
                              ("decision = %s", "AUTHORIZE"), ("purpose = %s", "rewritten"),
                              ("reason_codes = %s", ["WITHIN_POLICY"])):  # fmt: skip
        _refused(w.conn, lambda a=assignment, v=value: w.conn.execute(
            "UPDATE agentpay.purchase_requests SET " + a + " WHERE id = %s",  # noqa: S608
            (v, open_id)), "purchase_requests_transition")  # fmt: skip


def test_terminal_requests_never_change_as_app(world: World) -> None:
    _probe_terminal(world)


def test_terminal_requests_never_change_as_the_owner(owner_world: World) -> None:
    _probe_terminal(owner_world)


def test_a_null_status_passes_the_trigger_and_is_refused_by_not_null(owner_world: World) -> None:
    w = owner_world
    request_id = w.add(w.purchase())
    with pytest.raises(errors.NotNullViolation), w.conn.transaction():
        w.conn.execute(
            "UPDATE agentpay.purchase_requests SET status = NULL WHERE id = %s", (request_id,)
        )
    with pytest.raises(errors.NotNullViolation), w.conn.transaction():
        w.add(w.purchase(status=None))


def test_trigger_function_is_invoker_owned_by_the_migrator_and_not_executable(
    migrator: psycopg.Connection,
) -> None:
    row = migrator.execute(
        "SELECT p.prosecdef, pg_get_userbyid(p.proowner), p.prosrc,"
        " EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a"
        "         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_proc p WHERE p.oid = 'agentpay.forbid_purchase_request_reopen()'::regprocedure",
        (APP_ROLE,),
    ).fetchone()
    assert row is not None
    secdef, owner, source, public_exec, app_exec = row
    assert (secdef, owner, public_exec, app_exec) == (False, MIGRATION_ROLE, False, False)
    assert "\\" not in source  # the migration's colon escaping must not leak into the body
    trigger = migrator.execute(
        "SELECT tgenabled, pg_get_triggerdef(oid) FROM pg_trigger"
        " WHERE tgname = 'purchase_requests_forbid_reopen'"
    ).fetchone()
    assert trigger is not None
    assert trigger[0] == "O"
    assert "BEFORE INSERT OR UPDATE ON agentpay.purchase_requests FOR EACH ROW" in trigger[1]


def test_app_cannot_disable_drop_or_replace_the_trigger(world: World) -> None:
    for statement in (
        "ALTER TABLE agentpay.purchase_requests DISABLE TRIGGER purchase_requests_forbid_reopen",
        "DROP TRIGGER purchase_requests_forbid_reopen ON agentpay.purchase_requests",
        "CREATE OR REPLACE FUNCTION agentpay.forbid_purchase_request_reopen() RETURNS trigger"
        " LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'",
        "SET LOCAL session_replication_role = replica",
    ):
        with pytest.raises(errors.InsufficientPrivilege), world.conn.transaction():
            world.conn.execute(statement)


# ---- expires_at (AP-7, AP-8) ---------------------------------------------------------------


def test_expires_at_is_null_exactly_on_a_deny(world: World) -> None:
    _probe_expiry_presence(world)


def test_expires_at_is_finite_and_not_before_creation(world: World) -> None:
    w, c = world, world.conn
    _accepted(c, lambda: w.add(w.purchase(expires_at=NOW)))  # equal: the M2 backfill value
    _refused(c, lambda: w.add(w.purchase(expires_at=NOW - timedelta(microseconds=1))),
             "purchase_requests_expiry_valid")  # fmt: skip
    _refused(c, lambda: c.execute(
        "INSERT INTO agentpay.purchase_requests (id, tenant_id, agent_id, merchant_id,"
        " amount_minor, currency, purpose, status, decision, reason_codes, policy_version_id,"
        " policy_snapshot, request_hash, created_at, updated_at, expires_at)"
        " VALUES (%s, %s, %s, 'acme', 1, 'INR', 'qa', 'APPROVED', 'AUTHORIZE',"
        " ARRAY['WITHIN_POLICY'], %s, '{}', %s, %s, %s, 'infinity')",
        (_id(), w.tenant, w.agent, w.versions[w.agent], bytes(32), NOW, NOW)),
        "purchase_requests_expiry_valid")  # fmt: skip


@pytest.mark.parametrize("source", OPEN)
def test_a_request_never_expires_before_its_deadline(world: World, source: str) -> None:
    w = world
    decision = "AUTHORIZE" if source == "APPROVED" else "REQUIRE_HUMAN_APPROVAL"
    request_id = w.add(w.purchase(decision))
    _refused(w.conn, lambda: _move(w.conn, request_id, "EXPIRED", DUE - timedelta(microseconds=1)),
             "purchase_requests_expiry_not_early")  # fmt: skip
    assert _move(w.conn, request_id, "EXPIRED", DUE) == 1  # exactly at the deadline


def test_the_app_can_never_update_expires_at(world: World) -> None:
    w = world
    request_id = w.add(w.purchase())
    for statement in (
        "UPDATE agentpay.purchase_requests SET expires_at = expires_at WHERE id = %s",
        # Not even alongside a legal transition.
        "UPDATE agentpay.purchase_requests SET status = 'APPROVED', expires_at = expires_at"
        " WHERE id = %s",
    ):
        with pytest.raises(errors.InsufficientPrivilege), w.conn.transaction():
            w.conn.execute(statement, (request_id,))


# ---- decision / status (purchase_requests_decision_status) ------------------------------------


def test_an_authorised_request_can_expire_but_is_never_pending_or_denied(
    owner_world: World,
) -> None:
    # As the owner: born APPROVED, then the legal transition APPROVED -> EXPIRED. DENIED and
    # PENDING are refused at birth by the trigger's creation-pair rule (ADR-111) before the
    # decision_status CHECK is reached (test_m4_schema.py checks that CHECK on its own).
    w = owner_world
    request_id = w.add(w.purchase("AUTHORIZE"))
    assert _move(w.conn, request_id, "EXPIRED", DUE) == 1
    for status in ("DENIED", "PENDING_APPROVAL"):
        _refused(w.conn, lambda s=status: w.add(w.purchase("AUTHORIZE", status=s)),
                 "purchase_requests_created_status")  # fmt: skip
    for status in ("APPROVED", "PENDING_APPROVAL"):
        _refused(w.conn, lambda s=status: w.add(w.purchase("DENY", status=s)),
                 "purchase_requests_created_status")  # fmt: skip


# ---- approvals (§18.3, AP-1..AP-5) ----------------------------------------------------------


def test_a_well_formed_approve_and_deny_are_stored(world: World) -> None:
    w = world
    approved, denied, policy_less = w.purchase(), w.purchase(), w.purchase()
    for r in (approved, denied, policy_less):
        w.add(r)
    _accepted(w.conn, lambda: _insert(w.conn, "approvals", w.approval(approved)))
    note = "Approved for the Q4 credit pack"
    _accepted(w.conn, lambda: _insert(w.conn, "approvals", w.denial(denied, note=note)))
    # POLICY_NOT_CONFIGURED at approve time: a DENY re-evaluation with no policy version.
    _accepted(w.conn, lambda: _insert(w.conn, "approvals", w.approval(
        policy_less, outcome="DENIED", revalidation_decision="DENY",
        revalidation_reason_codes=["POLICY_NOT_CONFIGURED"],
        revalidation_policy_version_id=None)))  # fmt: skip


def test_hard_codes_are_never_approved(world: World) -> None:
    _probe_hard_code_never_approved(world)


def test_the_approve_outcome_follows_its_revalidation(world: World) -> None:
    w, c = world, world.conn
    r = w.purchase()
    w.add(r)
    _refused(c, lambda: _insert(c, "approvals", w.approval(r, outcome="DENIED")),
             "approvals_outcome_matches_revalidation")  # fmt: skip
    _refused(c, lambda: _insert(c, "approvals", w.approval(
        r, revalidation_decision="REQUIRE_HUMAN_APPROVAL",
        revalidation_reason_codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"], outcome="DENIED")),
        "approvals_outcome_matches_revalidation")  # fmt: skip
    # Above the threshold again is still approvable by the human (ADR-102).
    _accepted(c, lambda: _insert(c, "approvals", w.approval(
        r, revalidation_decision="REQUIRE_HUMAN_APPROVAL",
        revalidation_reason_codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"])))  # fmt: skip


def test_daily_limit_exceeded_is_alone_and_ends_denied(world: World) -> None:
    w, c = world, world.conn
    r = w.purchase()
    w.add(r)
    deny = {"revalidation_decision": "DENY", "outcome": "DENIED"}
    for codes in (["DAILY_LIMIT_EXCEEDED", "MERCHANT_BLOCKED"],
                  ["AGENT_REVOKED", "DAILY_LIMIT_EXCEEDED"],
                  ["DAILY_LIMIT_EXCEEDED", "DAILY_LIMIT_EXCEEDED"]):  # fmt: skip
        _refused(c, lambda cs=codes: _insert(c, "approvals", w.approval(
            r, revalidation_reason_codes=cs, **deny)),
            "approvals_revalidation_daily_limit_alone")  # fmt: skip
    _refused(c, lambda: _insert(c, "approvals", w.approval(
        r, revalidation_decision="DENY", revalidation_reason_codes=["DAILY_LIMIT_EXCEEDED"])),
        "approvals_outcome_matches_revalidation")  # fmt: skip
    _accepted(c, lambda: _insert(c, "approvals", w.approval(
        r, revalidation_reason_codes=["DAILY_LIMIT_EXCEEDED"], **deny)))  # fmt: skip


def test_deny_carries_no_revalidation_and_approve_always_does(world: World) -> None:
    w, c = world, world.conn
    r = w.purchase()
    w.add(r)
    _refused(c, lambda: _insert(c, "approvals", w.denial(r, outcome="APPROVED")),
             "approvals_deny_outcome")  # fmt: skip
    for over in ({"revalidation_decision": "DENY"},
                 {"revalidation_reason_codes": ["MERCHANT_BLOCKED"]},
                 {"revalidation_policy_version_id": w.versions[w.agent]}):  # fmt: skip
        _refused(c, lambda o=over: _insert(c, "approvals", w.denial(r, **o)),
                 "approvals_revalidation_presence")  # fmt: skip
    for over in ({"revalidation_decision": None}, {"revalidation_reason_codes": None}):
        _refused(c, lambda o=over: _insert(c, "approvals", w.approval(r, **o)),
                 "approvals_revalidation_presence")  # fmt: skip
    # The policy version is NULL exactly with POLICY_NOT_CONFIGURED.
    _refused(c, lambda: _insert(c, "approvals", w.approval(
        r, revalidation_policy_version_id=None)), "approvals_revalidation_presence")  # fmt: skip
    _refused(c, lambda: _insert(c, "approvals", w.approval(
        r, outcome="DENIED", revalidation_decision="DENY",
        revalidation_reason_codes=["POLICY_NOT_CONFIGURED"])),
        "approvals_revalidation_presence")  # fmt: skip


@pytest.mark.parametrize(
    "codes",
    [[], ["BUDGET_EXCEEDED"], ["merchant_blocked"], ["MERCHANT_BLOCKED", None],
     [*HARD_CODES, "POLICY_NOT_CONFIGURED", "MERCHANT_BLOCKED"]],
)  # fmt: skip
def test_revalidation_reason_codes_are_from_the_catalogue(world: World, codes: list[Any]) -> None:
    w = world
    r = w.purchase()
    w.add(r)
    _refused(w.conn, lambda: _insert(w.conn, "approvals", w.approval(
        r, outcome="DENIED", revalidation_decision="DENY", revalidation_reason_codes=codes,
        revalidation_policy_version_id=None if "POLICY_NOT_CONFIGURED" in codes
        else w.versions[w.agent])), "approvals_revalidation_reason_codes_valid")  # fmt: skip


@pytest.mark.parametrize(
    "note",
    ["", " leading", "trailing ", "tab\there", "line\nbreak", "x" * 501, "see agp_abc",
     "AGP_", unicodedata.normalize("NFD", "café")],
)  # fmt: skip
def test_an_invalid_note_is_refused(world: World, note: str) -> None:
    w = world
    r = w.purchase()
    w.add(r)
    _refused(w.conn, lambda: _insert(w.conn, "approvals", w.denial(r, note=note)),
             "approvals_note_valid")  # fmt: skip


def test_the_longest_note_and_finite_decided_at(world: World) -> None:
    w, c = world, world.conn
    r, r2 = w.purchase(), w.purchase()
    w.add(r)
    w.add(r2)
    _accepted(c, lambda: _insert(c, "approvals", w.denial(r, note="é" * 500)))
    _refused(c, lambda: c.execute(
        "INSERT INTO agentpay.approvals (id, tenant_id, agent_id, purchase_request_id,"
        " approver_id, action, outcome, decided_at) VALUES (%s, %s, %s, %s, %s, 'DENY', 'DENIED',"
        " 'infinity')", (_id(), w.tenant, w.agent, r2["id"], w.approver)),
        "approvals_decided_at_finite")  # fmt: skip


def test_one_approval_per_request(world: World) -> None:
    w, c = world, world.conn
    r = w.purchase()
    w.add(r)
    _insert(c, "approvals", w.denial(r))
    _refused(c, lambda: _insert(c, "approvals", w.approval(r)), "approvals_purchase_key",
             errors.UniqueViolation)  # fmt: skip
    _refused(c, lambda: _insert(c, "approvals", w.denial(r, approver_id=w.approver2)),
             "approvals_purchase_key", errors.UniqueViolation)  # fmt: skip


def test_the_approver_is_a_member_of_the_requests_tenant(world: World) -> None:
    w, c = world, world.conn
    r = w.purchase()
    w.add(r)
    for human in (w.outsider, w.stranger, _id()):
        _refused(c, lambda h=human: _insert(c, "approvals", w.denial(r, approver_id=h)),
                 "approvals_approver_fkey", errors.ForeignKeyViolation)  # fmt: skip
    _accepted(c, lambda: _insert(c, "approvals", w.denial(r, approver_id=w.approver2)))


def test_an_approval_belongs_to_its_requests_tenant_and_agent(world: World) -> None:
    w, c = world, world.conn
    r = w.purchase()
    w.add(r)
    other = w.purchase(agent=w.other_agent)
    w.add(other)
    # Tenant B (with its own member) pointing at tenant A's request; and the wrong agent.
    _refused(c, lambda: _insert(c, "approvals", w.denial(
        r, tenant_id=w.other_tenant, approver_id=w.outsider)), "approvals_purchase_fkey",
        errors.ForeignKeyViolation)  # fmt: skip
    _refused(c, lambda: _insert(c, "approvals", w.denial(r, agent_id=w.agent2)),
             "approvals_purchase_fkey", errors.ForeignKeyViolation)  # fmt: skip
    # Tenant A's approver on tenant B's request.
    _refused(c, lambda: _insert(c, "approvals", w.denial(other, tenant_id=w.tenant)),
             "approvals_purchase_fkey", errors.ForeignKeyViolation)  # fmt: skip
    # The revalidation policy version must be this agent's.
    for version in (w.versions[w.agent2], w.versions[w.other_agent]):
        _refused(c, lambda v=version: _insert(c, "approvals", w.approval(
            r, revalidation_policy_version_id=v)),
            "approvals_revalidation_policy_version_fkey", errors.ForeignKeyViolation)  # fmt: skip


# ---- idempotency_records (§18.3, ADR-106, AP-10) ---------------------------------------------


def _agent_record(w: World, resource_id: uuid.UUID, **over: Any) -> dict[str, Any]:
    return w.record("purchase_request.create", resource_id=resource_id) | {
        "agent_id": w.agent, "human_principal_id": None} | over  # fmt: skip


@pytest.mark.parametrize(
    ("operation", "agent", "human"),
    [
        ("purchase_request.create", True, True),
        ("purchase_request.create", False, False),
        ("purchase_request.create", False, True),
        ("approval.approve", True, False),
        ("approval.approve", True, True),
        ("approval.approve", False, False),
        ("approval.deny", True, False),
    ],
)
def test_exactly_one_principal_and_the_operation_says_which(
    world: World, operation: str, agent: bool, human: bool
) -> None:
    w = world
    request_id = w.add(w.purchase())
    row = w.record(operation, resource_id=request_id) | {
        "agent_id": w.agent if agent else None,
        "human_principal_id": w.approver if human else None,
    }
    _refused(w.conn, lambda: _insert(w.conn, "idempotency_records", row),
             "idempotency_records_principal_shape")  # fmt: skip


def test_an_agent_record_is_unchanged_by_m4(world: World) -> None:
    w = world
    request_id = w.add(w.purchase())
    _accepted(w.conn, lambda: _insert(w.conn, "idempotency_records", _agent_record(w, request_id)))
    _refused(w.conn, lambda: _insert(w.conn, "idempotency_records", _agent_record(
        w, request_id, response_status=200, response_body=b"{}")),
        "idempotency_records_response_status_valid")  # fmt: skip


@pytest.mark.parametrize("operation", ["approval.approve", "approval.deny"])
def test_a_human_record_answers_200_and_points_at_its_approval(
    world: World, operation: str
) -> None:
    w, c = world, world.conn
    r = w.purchase()
    w.add(r)
    approval_id = _id()
    # Claim first (§18.8 step 2), approval later: legal only because the FK is deferred.
    _insert(c, "idempotency_records", w.record(operation, resource_id=approval_id))
    _insert(c, "approvals", w.denial(r, id=approval_id))
    c.execute("SET CONSTRAINTS agentpay.idempotency_records_approval_fkey IMMEDIATE")
    c.execute("SET CONSTRAINTS ALL DEFERRED")
    c.execute(
        "UPDATE agentpay.idempotency_records SET response_status = 200, response_body = %s"
        " WHERE resource_id = %s",
        (b"{}", approval_id),
    )
    _refused(c, lambda: _insert(c, "idempotency_records", w.record(
        operation, resource_id=approval_id, response_status=201, response_body=b"{}")),
        "idempotency_records_response_status_valid")  # fmt: skip


@pytest.mark.parametrize(
    "resource",
    ["no such approval", "another approver's approval", "another tenant's approval"],
)
def test_the_deferred_approval_fk_refuses_a_record_of_someone_elses_approval(
    world: World, resource: str
) -> None:
    w, c = world, world.conn
    mine, other = w.purchase(), w.purchase(agent=w.other_agent)
    w.add(mine)
    w.add(other)
    _insert(c, "approvals", w.denial(mine, approver_id=w.approver2))
    foreign = w.denial(other, tenant_id=w.other_tenant, approver_id=w.outsider)
    _insert(c, "approvals", foreign)
    resource_id = {
        "no such approval": _id(),
        "another approver's approval": c.execute(
            "SELECT id FROM agentpay.approvals WHERE purchase_request_id = %s", (mine["id"],)
        ).fetchone()[0],  # type: ignore[index]
        "another tenant's approval": foreign["id"],
    }[resource]
    with pytest.raises(errors.ForeignKeyViolation) as caught, c.transaction():
        _insert(c, "idempotency_records", w.record(resource_id=resource_id))
        c.execute("SET CONSTRAINTS agentpay.idempotency_records_approval_fkey IMMEDIATE")
    assert caught.value.diag.constraint_name == "idempotency_records_approval_fkey"
    c.execute("SET CONSTRAINTS ALL DEFERRED")


def test_the_human_must_be_a_member_of_the_records_tenant(world: World) -> None:
    w = world
    for human in (w.outsider, w.stranger):
        _refused(w.conn, lambda h=human: _insert(w.conn, "idempotency_records", w.record(human=h)),
                 "idempotency_records_human_fkey", errors.ForeignKeyViolation)  # fmt: skip


def test_human_scope_key(world: World) -> None:
    """One record per (tenant, human, operation, key); approve and deny keys are independent,
    and a human key never collides with an agent key (both scopes NULLS DISTINCT)."""
    w, c = world, world.conn
    key = "approve-key-1"
    _insert(c, "idempotency_records", w.record(idempotency_key=key))
    _refused(c, lambda: _insert(c, "idempotency_records", w.record(idempotency_key=key)),
             "idempotency_records_human_scope_key", errors.UniqueViolation)  # fmt: skip
    _accepted(c, lambda: _insert(c, "idempotency_records", w.record(
        "approval.deny", idempotency_key=key)))  # fmt: skip
    _accepted(c, lambda: _insert(c, "idempotency_records", w.record(
        human=w.approver2, idempotency_key=key)))  # fmt: skip
    request_id = w.add(w.purchase())
    _accepted(c, lambda: _insert(c, "idempotency_records", _agent_record(
        w, request_id, idempotency_key=key)))  # fmt: skip
    # Two agent rows with the same key are still refused by the M2 scope key.
    _refused(c, lambda: _insert(c, "idempotency_records", _agent_record(
        w, request_id, idempotency_key=key)), "idempotency_records_scope_key",
        errors.UniqueViolation)  # fmt: skip


def test_constraint_catalogue_of_the_m4_keys(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT conname, condeferrable, condeferred, confdeltype, pg_get_constraintdef(oid)"
        " FROM pg_constraint WHERE conname = ANY(%s)",
        (
            [
                "idempotency_records_approval_fkey",
                "idempotency_records_human_fkey",
                "idempotency_records_human_scope_key",
                "approvals_purchase_key",
                "approvals_approver_fkey",
                "approvals_purchase_fkey",
                "approvals_revalidation_policy_version_fkey",
                "approvals_tenant_approver_id_key",
                "tenant_memberships_tenant_principal_key",
            ],
        ),
    ).fetchall()
    got = {name: (d, dd, deltype, definition) for name, d, dd, deltype, definition in rows}
    assert len(got) == 9
    assert got["idempotency_records_approval_fkey"][:3] == (True, True, "r")
    assert got["idempotency_records_approval_fkey"][3] == (
        "FOREIGN KEY (tenant_id, human_principal_id, resource_id)"
        " REFERENCES agentpay.approvals(tenant_id, approver_id, id)"
        " ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED"
    )
    immediate_fks = (
        "idempotency_records_human_fkey",
        "approvals_approver_fkey",
        "approvals_purchase_fkey",
        "approvals_revalidation_policy_version_fkey",
    )
    for name in immediate_fks:
        assert got[name][:3] == (False, False, "r"), name
    assert got["idempotency_records_human_scope_key"][3] == (
        "UNIQUE (tenant_id, human_principal_id, operation, idempotency_key)"
    )
    assert got["tenant_memberships_tenant_principal_key"][3] == (
        "UNIQUE (tenant_id, human_principal_id)"
    )


def test_the_two_partial_indexes(migrator: psycopg.Connection) -> None:
    rows = dict(
        migrator.execute(
            "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = %s"
            " AND tablename = 'purchase_requests' AND indexname LIKE %s",
            (SCHEMA, "%\\_idx"),
        ).fetchall()
    )
    assert rows["purchase_requests_pending_queue_idx"].endswith(
        "USING btree (tenant_id, expires_at, id) WHERE (status = 'PENDING_APPROVAL'::text)"
    )
    # AUTHORIZED added when M5 re-created the janitor index (ADR-128, DATA_MODEL §19.3).
    assert rows["purchase_requests_open_expiry_idx"].endswith(
        "USING btree (expires_at, id) WHERE (status = ANY"
        " (ARRAY['PENDING_APPROVAL'::text, 'APPROVED'::text, 'AUTHORIZED'::text]))"
    )


# ---- privileges (§18.5) ----------------------------------------------------------------------


def _true(conn: psycopg.Connection, query: str, params: tuple[Any, ...]) -> bool:
    row = conn.execute(query, params).fetchone()
    assert row is not None
    return bool(row[0])


@pytest.mark.parametrize(
    ("table", "privileges", "columns", "updatable"),
    [
        ("approvals", {"SELECT", "INSERT"}, APPROVAL_COLUMNS, set()),
        ("purchase_requests", {"SELECT", "INSERT"}, REQUEST_COLUMNS, {"status", "updated_at"}),
        ("idempotency_records", {"SELECT", "INSERT", "DELETE"},
         ("id", "tenant_id", "agent_id", "human_principal_id", "operation", "idempotency_key",
          "request_hash", "resource_id", "response_status", "response_body", "created_at",
          "expires_at"), {"response_status", "response_body"}),
    ],
)  # fmt: skip
def test_app_privileges_are_exactly_section_18_5(
    migrator: psycopg.Connection,
    table: str,
    privileges: set[str],
    columns: tuple[str, ...],
    updatable: set[str],
) -> None:
    qualified = f"{SCHEMA}.{table}"
    held = {
        p
        for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
        if _true(migrator, "SELECT has_table_privilege(%s, %s, %s)", (APP_ROLE, qualified, p))
    }
    assert held == privileges
    actual_columns = {
        r[0]
        for r in migrator.execute(
            "SELECT column_name FROM information_schema.columns"
            " WHERE table_schema = %s AND table_name = %s",
            (SCHEMA, table),
        )
    }
    assert actual_columns == set(columns)
    granted = {
        col
        for col in columns
        if _true(
            migrator,
            "SELECT has_column_privilege(%s, %s, %s, 'UPDATE')",
            (APP_ROLE, qualified, col),
        )
    }
    assert granted == updatable
    owner = migrator.execute(
        "SELECT tableowner FROM pg_tables WHERE schemaname = %s AND tablename = %s",
        (SCHEMA, table),
    ).fetchone()
    assert owner == (MIGRATION_ROLE,)
    public = migrator.execute(
        "SELECT count(*) FROM pg_class c, aclexplode(c.relacl) a"
        " WHERE c.oid = %s::regclass AND a.grantee = 0",
        (qualified,),
    ).fetchone()
    assert public == (0,)


@pytest.mark.parametrize(
    "column", [c for c in REQUEST_COLUMNS if c not in ("status", "updated_at")]
)
def test_app_is_refused_update_of_every_other_request_column(world: World, column: str) -> None:
    request_id = world.add(world.purchase())
    stmt = sql.SQL("UPDATE agentpay.purchase_requests SET {c} = {c} WHERE id = %s").format(
        c=sql.Identifier(column)
    )
    with pytest.raises(errors.InsufficientPrivilege), world.conn.transaction():
        world.conn.execute(stmt, (request_id,))


def test_app_can_lock_a_request_and_never_delete_one(world: World) -> None:
    request_id = world.add(world.purchase())
    got = world.conn.execute(
        "SELECT status FROM agentpay.purchase_requests WHERE id = %s FOR UPDATE", (request_id,)
    ).fetchall()
    assert got == [("PENDING_APPROVAL",)]
    with pytest.raises(errors.InsufficientPrivilege), world.conn.transaction():
        world.conn.execute("DELETE FROM agentpay.purchase_requests WHERE id = %s", (request_id,))


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE agentpay.approvals SET note = note WHERE id = %(id)s",
        "UPDATE agentpay.approvals SET outcome = 'APPROVED' WHERE id = %(id)s",
        "DELETE FROM agentpay.approvals WHERE id = %(id)s",
        "SELECT id FROM agentpay.approvals WHERE id = %(id)s FOR UPDATE",
        "TRUNCATE agentpay.approvals",
    ],
)
def test_an_approval_never_changes_for_the_app(world: World, statement: str) -> None:
    r = world.purchase()
    world.add(r)
    approval = world.denial(r)
    _insert(world.conn, "approvals", approval)
    with pytest.raises(errors.InsufficientPrivilege), world.conn.transaction():
        world.conn.execute(statement, {"id": approval["id"]})


# ---- migration: backfill on pre-M4 data, downgrade guard -------------------------------------


def _ok(result: Any, what: str) -> None:
    assert result.returncode == 0, f"{what}: {result.returncode}\n{result.stdout}\n{result.stderr}"


def _version(conn: psycopg.Connection) -> list[str]:
    return [r[0] for r in conn.execute("SELECT version_num FROM public.alembic_version")]


def _bucket(
    conn: psycopg.Connection, w: World, day: datetime, reserved: int, committed: int
) -> None:
    _insert(conn, "budget_buckets", {"id": _id(), "tenant_id": w.tenant, "agent_id": w.agent,
                                     "currency": "INR", "budget_period": day.date(),
                                     "limit_minor": 10_000_000, "reserved_minor": reserved,
                                     "committed_minor": committed, "created_at": day,
                                     "updated_at": day})  # fmt: skip


def _reserve(
    conn: psycopg.Connection, request: Mapping[str, Any], expires_at: datetime, status: str
) -> None:
    reservation_id = _id()
    _insert(conn, "spending_reservations", {
        "id": reservation_id, "tenant_id": request["tenant_id"], "agent_id": request["agent_id"],
        "purchase_request_id": request["id"], "currency": request["currency"],
        "budget_period": request["created_at"].date(), "amount_minor": request["amount_minor"],
        "status": "HELD", "expires_at": expires_at, "created_at": request["created_at"],
        "closed_at": None})  # fmt: skip
    if status != "HELD":
        conn.execute(
            "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s WHERE id = %s",
            (status, expires_at, reservation_id),
        )


def _snapshot(conn: psycopg.Connection) -> dict[uuid.UUID, tuple[Any, ...]]:
    return {
        r[0]: tuple(r[1:])
        for r in conn.execute(
            "SELECT id, status, decision, reason_codes, amount_minor, created_at, updated_at"
            " FROM agentpay.purchase_requests"
        )
    }


def test_backfill_on_pre_m4_rows_sets_only_expires_at(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M3, database=db), "upgrade M3")
    yesterday = NOW - timedelta(days=1)
    expected: dict[uuid.UUID, datetime | None] = {}
    m2_rows: list[uuid.UUID] = []
    held_pending: uuid.UUID | None = None
    with postgres.connect_app(db) as a, a.transaction():
        w = _world(a, m4=False)
        _bucket(a, w, NOW, reserved=500_000, committed=0)
        _bucket(a, w, yesterday, reserved=0, committed=250_000)
        # M2 rows (no reservation): due at once, expires_at = created_at.
        for decision in ("AUTHORIZE", "REQUIRE_HUMAN_APPROVAL"):
            row = w.purchase(decision, created_at=NOW - timedelta(days=2),
                             updated_at=NOW - timedelta(days=2) + timedelta(seconds=3))  # fmt: skip
            w.add(row)
            expected[row["id"]] = row["created_at"]
            m2_rows.append(row["id"])
        # M3 rows: each takes its reservation's deadline, whatever the reservation's state.
        for decision, created, status in (
            ("REQUIRE_HUMAN_APPROVAL", NOW, "HELD"),
            ("AUTHORIZE", NOW, "HELD"),
            ("AUTHORIZE", yesterday, "EXPIRED"),
            ("AUTHORIZE", yesterday, "COMMITTED"),
            ("REQUIRE_HUMAN_APPROVAL", yesterday, "RELEASED"),
        ):
            row = w.purchase(decision, created_at=created, updated_at=created)
            w.add(row)
            deadline = created + TTL + timedelta(seconds=len(expected))  # distinct per row
            _reserve(a, row, deadline, status)
            expected[row["id"]] = deadline
            if status == "HELD" and decision == "REQUIRE_HUMAN_APPROVAL":
                held_pending = row["id"]
        for reasons in (["MERCHANT_BLOCKED"], ["DAILY_LIMIT_EXCEEDED"]):
            row = w.purchase("DENY", reason_codes=reasons)
            w.add(row)
            expected[row["id"]] = None
    with postgres.connect_migrator(db) as m:
        before = _snapshot(m)
    _ok(postgres.alembic("upgrade", M4, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as m:
        assert _version(m) == [M4]
        assert _snapshot(m) == before  # no status, decision or updated_at change (F-73 part 1)
        got = dict(m.execute("SELECT id, expires_at FROM agentpay.purchase_requests").fetchall())
        assert got == expected
    # The backfilled rows obey the new rules: the held pending request can still be approved
    # and every M2 row is already due, so it can be expired at once (ADR-109).
    assert held_pending is not None
    with postgres.connect_app(db) as a, a.transaction(force_rollback=True):
        assert _move(a, held_pending, "APPROVED", NOW + timedelta(minutes=1)) == 1
        for m2_id in m2_rows:
            assert _move(a, m2_id, "EXPIRED", NOW) == 1


@pytest.mark.parametrize("kind", ["expired_request", "approval", "human_record"])
def test_downgrade_refuses_and_changes_nothing_while_m4_history_exists(
    postgres: PostgresInstance, fresh_database: str, kind: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4, database=db), "upgrade M4")
    with postgres.connect_app(db) as a, a.transaction():
        w = _world(a)
        r = w.purchase()
        w.add(r)
        if kind == "expired_request":
            assert _move(a, r["id"], "EXPIRED", DUE) == 1
        else:
            assert _move(a, r["id"], "DENIED", NOW + timedelta(minutes=1)) == 1
            approval = w.denial(r)
            if kind == "human_record":
                _insert(a, "idempotency_records", w.record("approval.deny",
                                                           resource_id=approval["id"]))  # fmt: skip
            _insert(a, "approvals", approval)
    result = postgres.alembic("downgrade", "-1", database=db)
    assert result.returncode != 0
    assert "refusing to downgrade 69a91957fb9a" in result.stderr + result.stdout
    with postgres.connect_migrator(db) as m:
        assert _version(m) == [M4]
        status, expires_at = m.execute(
            "SELECT status, expires_at FROM agentpay.purchase_requests WHERE id = %s", (r["id"],)
        ).fetchone()  # type: ignore[misc]
        assert (status, expires_at) == ("EXPIRED" if kind == "expired_request" else "DENIED", DUE)
        counts = m.execute(
            "SELECT (SELECT count(*) FROM agentpay.approvals),"
            " (SELECT count(*) FROM agentpay.idempotency_records"
            "   WHERE human_principal_id IS NOT NULL),"
            " (SELECT count(*) FROM pg_trigger WHERE tgname = 'purchase_requests_forbid_reopen')"
        ).fetchone()
        assert counts == (
            0 if kind == "expired_request" else 1,
            1 if kind == "human_record" else 0,
            1,
        )


def test_downgrade_with_only_open_requests_succeeds_and_upgrade_backfills_again(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4, database=db), "upgrade M4")
    with postgres.connect_app(db) as a, a.transaction():
        w = _world(a)
        _bucket(a, w, NOW, reserved=250_000, committed=0)
        r = w.purchase()
        w.add(r)
        _reserve(a, r, DUE, "HELD")
        orphan = w.purchase()
        w.add(orphan)  # PENDING with no reservation (inconsistent, but legal for the schema)
        w.add(w.purchase("DENY"))
    _ok(postgres.alembic("downgrade", "-1", database=db), "downgrade -1")
    with postgres.connect_migrator(db) as m:
        assert _version(m) == [M3]
        assert m.execute(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'agentpay'"
            " AND table_name = 'purchase_requests' AND column_name = 'expires_at'"
        ).fetchone() == (0,)
        assert m.execute("SELECT to_regclass('agentpay.approvals')").fetchone() == (None,)
    _ok(postgres.alembic("upgrade", M4, database=db), "upgrade M4 again")
    with postgres.connect_migrator(db) as m:
        got = dict(m.execute("SELECT id, expires_at FROM agentpay.purchase_requests").fetchall())
    assert got[r["id"]] == DUE
    assert got[orphan["id"]] == NOW
    assert sorted(v is None for v in got.values()) == [False, False, True]


# ---- mutation checks: drop the rule in a throwaway database, the probe must fail -------------

MUTATIONS: dict[str, tuple[str, Callable[[World], None]]] = {
    "reopen_trigger": (
        "DROP TRIGGER purchase_requests_forbid_reopen ON agentpay.purchase_requests",
        _probe_terminal,
    ),
    "decision_reasons": (
        "ALTER TABLE agentpay.approvals DROP CONSTRAINT approvals_revalidation_decision_reasons",
        _probe_hard_code_never_approved,
    ),
    "expiry_presence": (
        "ALTER TABLE agentpay.purchase_requests DROP CONSTRAINT purchase_requests_expiry_presence",
        _probe_expiry_presence,
    ),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_makes_the_probe_fail(
    postgres: PostgresInstance, fresh_database: str, name: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    ddl, probe = MUTATIONS[name]
    with postgres.connect_app(db) as a, a.transaction(force_rollback=True):
        probe(_world(a))  # sanity: the probe passes on the intact schema
    with postgres.connect_migrator(db) as m:
        m.execute(ddl)
    with (
        postgres.connect_app(db) as a,
        a.transaction(force_rollback=True),
        pytest.raises((pytest.fail.Exception, AssertionError)),
    ):
        probe(_world(a))
