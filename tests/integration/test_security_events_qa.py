"""QA for the ``security_events`` writer (M1-18), against the migrated schema as ``agentpay_app``.

What the developer's file does not cover:

- the record's checks agree with the database in the direction that matters at run time: any
  record the Python side accepts must insert, or an authentication rejection becomes a ``503``
  (DATA_MODEL §9.6). Edge values: IPv6 forms, astral-plane text at the length limits, NUL,
  lone surrogates;
- the counter survives an insert the *database* refuses (not only a fake that raises);
- the lock probe is shown to fail on the real writer path, by giving ``security_events`` a
  foreign key to ``agent_credentials`` for the duration of one test (ADR-063);
- a secret placed in a mistyped column never reaches a row and never reaches the driver's error
  text.

Defects are strict xfails (docs/TESTING.md §4, "Known defects").
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from prometheus_client import CollectorRegistry

from agentpay.application.context import AdminContext
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.security_events import record_security_event
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.records import Actor, SecurityEventReason, SecurityEventRecord
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import format_agent_credential
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.observability.metrics import SECURITY_EVENTS_METRIC, SecurityEventMetrics

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

KEY = Secret(b"qa-security-events-pepper-not-a-secret")
MARKER_SECRET = "QAleakQA" + "w" * 27 + "QAleakQA"  # 43 base64url characters
assert len(MARKER_SECRET) == 43
HTTP: dict[str, Any] = {"request_method": "GET", "request_path": "/v1/agents/me"}
LOCK_WAIT_SECONDS = 3.0


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def uow(engine: sa.Engine) -> UnitOfWorkFactory:
    return sql_unit_of_work_factory(engine)


@pytest.fixture
def metrics() -> tuple[SecurityEventMetrics, CollectorRegistry]:
    registry = CollectorRegistry()
    return SecurityEventMetrics(registry, [r.value for r in SecurityEventReason]), registry


def _count(registry: CollectorRegistry, reason: SecurityEventReason) -> float | None:
    return registry.get_sample_value(f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason.value})


# ADR-067, written out here so a wrong production table cannot make the fixtures agree with it.
_AGENT_VALUE_REASONS = frozenset(
    {"malformed_credential", "unknown_credential", "secret_mismatch", "secret_unverifiable"}
)
_NO_PRINCIPAL_REASONS = frozenset({"missing_authorization", "malformed_authorization"})


def _principal_for(reason: SecurityEventReason) -> ActorType | None:
    if reason.value in _NO_PRINCIPAL_REASONS:
        return None
    return ActorType.AGENT if reason.value in _AGENT_VALUE_REASONS else ActorType.HUMAN


def _event(reason: SecurityEventReason, **columns: Any) -> SecurityEventRecord:
    """``principal_type`` follows the reason (ADR-067) unless a test sets it."""
    columns.setdefault("principal_type", _principal_for(reason))
    return SecurityEventRecord(
        id=columns.pop("id", None) or UuidV7Generator().new_id(),
        created_at=datetime.now(UTC),
        reason=reason,
        correlation_id=f"qa-se-{uuid.uuid4().hex}",
        **columns,
    )


def _stored(app: psycopg.Connection, event_id: Any) -> dict[str, Any] | None:
    with app.cursor(row_factory=psycopg.rows.dict_row) as cursor:
        return cursor.execute(
            "SELECT * FROM agentpay.security_events WHERE id = %s", (event_id,)
        ).fetchone()


def _write(
    uow: UnitOfWorkFactory, counter: SecurityEventMetrics, event: SecurityEventRecord
) -> None:
    with uow() as unit:
        record_security_event(unit, counter, event)
        unit.commit()


def _all_event_text(app: psycopg.Connection) -> str:
    row = app.execute(
        "SELECT coalesce((SELECT string_agg(s::text, '|') FROM agentpay.security_events s), '')"
        " || coalesce((SELECT string_agg(a::text, '|') FROM agentpay.audit_events a), '')"
    ).fetchone()
    assert row is not None
    return str(row[0])


# --- Python accepts => the database accepts --------------------------------------------------

_HUMAN = SecurityEventReason.INSUFFICIENT_ROLE
_PLAIN = SecurityEventReason.MISSING_AUTHORIZATION
ASTRAL = "\U0001f600"  # one code point, four UTF-8 bytes
LINE_SEPARATOR = chr(0x2028)
RLO = chr(0x202E)  # right-to-left override
ANY_IPV4 = ".".join(["0"] * 4)  # the unspecified address, as a client address

ACCEPTED_BOTH_SIDES: dict[str, tuple[SecurityEventReason, dict[str, Any]]] = {
    "ipv4 unspecified": (_PLAIN, HTTP | {"client_address": ANY_IPV4}),
    "ipv6 unspecified": (_PLAIN, HTTP | {"client_address": "::"}),
    "ipv6 upper case": (_PLAIN, HTTP | {"client_address": "2001:DB8::A"}),
    "ipv6 full form": (
        _PLAIN,
        HTTP | {"client_address": "2001:0db8:0000:0000:0000:0000:0000:0001"},
    ),
    "ipv4-mapped ipv6": (_PLAIN, HTTP | {"client_address": "::ffff:192.0.2.1"}),
    "ipv4-compatible ipv6": (_PLAIN, HTTP | {"client_address": "::1.2.3.4"}),
    "ipv6 max": (_PLAIN, HTTP | {"client_address": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}),
    "path of 2048 astral code points": (
        _PLAIN,
        {"request_method": "GET", "request_path": "/" + ASTRAL * 2047},
    ),
    "path with C1 and line separator": (
        _PLAIN,
        {"request_method": "GET", "request_path": "/a\x85b" + LINE_SEPARATOR + "c" + RLO + "d"},
    ),
    "method of 16 letters": (_PLAIN, {"request_method": "X" * 16, "request_path": "/"}),
    "human ids of 255 astral code points": (
        _HUMAN,
        HTTP | {"human_issuer": ASTRAL * 255, "human_subject": ASTRAL * 255},
    ),
}


@pytest.mark.parametrize("case", list(ACCEPTED_BOTH_SIDES))
def test_edge_values_the_record_accepts_also_insert(
    case: str,
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    reason, columns = ACCEPTED_BOTH_SIDES[case]
    event = _event(reason, **columns)
    _write(uow, metrics[0], event)
    row = _stored(app, event.id)
    assert row is not None
    assert row["request_path"] == event.request_path
    assert row["human_issuer"] == event.human_issuer


REFUSED_BY_THE_DATABASE_ONLY: dict[str, tuple[SecurityEventReason, dict[str, Any]]] = {
    "NUL in human_issuer": (_HUMAN, HTTP | {"human_issuer": "iss\x00", "human_subject": "s"}),
    "NUL in human_subject": (_HUMAN, HTTP | {"human_issuer": "iss", "human_subject": "s\x00"}),
    "lone surrogate in human_subject": (
        _HUMAN,
        HTTP | {"human_issuer": "iss", "human_subject": "s\ud800"},
    ),
    "lone surrogate in request_path": (
        _PLAIN,
        {"request_method": "GET", "request_path": "/v1/\udc80"},
    ),
}


@pytest.mark.xfail(
    strict=True,
    reason="QA-M1-18-1: the record accepts NUL and lone surrogates in human_issuer, "
    "human_subject and request_path; PostgreSQL text (or the UTF-8 encoder) refuses them, so "
    "the insert fails instead of the record",
)
@pytest.mark.parametrize("case", list(REFUSED_BY_THE_DATABASE_ONLY))
def test_a_value_the_database_refuses_is_refused_by_the_record_first(
    case: str,
    uow: UnitOfWorkFactory,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    reason, columns = REFUSED_BY_THE_DATABASE_ONLY[case]
    try:
        event = _event(reason, **columns)
    except (ValueError, TypeError):
        return  # the record refused it: the database is never asked
    _write(uow, metrics[0], event)  # raises today: a driver or database error


def test_the_database_does_refuse_those_values(
    uow: UnitOfWorkFactory,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """Control for the xfail above: it fails for the stated reason, not for another."""
    for case, (reason, columns) in REFUSED_BY_THE_DATABASE_ONLY.items():
        event = _event(reason, **columns)
        with pytest.raises((sa.exc.DataError, sa.exc.StatementError, UnicodeEncodeError)):
            _write(uow, metrics[0], event)
        assert case


# --- A secret in a mistyped column ----------------------------------------------------------


def test_a_presented_credential_in_credential_id_never_reaches_the_driver(
    uow: UnitOfWorkFactory,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """QA-M1-18-2, fixed in M1-05: the record refuses the mistyped column with a ``TypeError``
    naming it, so nothing reaches the driver."""
    presented = format_agent_credential(uuid.uuid4(), Secret(MARKER_SECRET)).reveal()
    assert isinstance(presented, str)
    _event(SecurityEventReason.UNKNOWN_CREDENTIAL, credential_id=uuid.uuid4(), **HTTP)  # control
    with pytest.raises(TypeError, match=r"^credential_id must be") as refused:
        event = _event(SecurityEventReason.UNKNOWN_CREDENTIAL, credential_id=presented, **HTTP)
        _write(uow, metrics[0], event)
    assert MARKER_SECRET not in str(refused.value)


def test_the_app_engine_hides_bound_parameters_from_database_errors(
    uow: UnitOfWorkFactory,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """QA-M1-18-2 second half: ``hide_parameters=True`` on the app engine. A duplicate insert
    whose correlation ID is a marker: the IntegrityError text must not carry bound values."""
    marker = f"qa-hidden-{uuid.uuid4().hex}"
    event = SecurityEventRecord(
        id=UuidV7Generator().new_id(),
        created_at=datetime.now(UTC),
        reason=SecurityEventReason.MISSING_AUTHORIZATION,
        correlation_id=marker,
        **HTTP,
    )
    _write(uow, metrics[0], event)
    with pytest.raises(sa.exc.IntegrityError) as refused:
        _write(uow, metrics[0], event)
    assert marker not in str(refused.value)
    assert "hidden due to hide_parameters" in str(refused.value)


def test_a_mistyped_credential_id_never_lands_in_a_row(
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """Whatever the record lets through, the uuid column keeps the text out of the table; and
    a ``Secret`` cannot be adapted by the driver at all."""
    presented = format_agent_credential(uuid.uuid4(), Secret(MARKER_SECRET)).reveal()
    for value in (presented, Secret(presented)):
        try:
            event = _event(SecurityEventReason.UNKNOWN_CREDENTIAL, credential_id=value, **HTTP)
        except (TypeError, ValueError):
            continue
        with pytest.raises(sa.exc.SQLAlchemyError):
            _write(uow, metrics[0], event)
    assert MARKER_SECRET not in _all_event_text(app)


# --- The counter survives an insert the database refuses ------------------------------------


def test_the_count_survives_an_insert_the_database_refuses(
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """The same event twice: the second insert violates ``security_events_pkey``. Both
    decisions are counted (DATA_MODEL §11.2), one row exists, and the second unit of work left
    nothing behind."""
    counter, registry = metrics
    event = _event(SecurityEventReason.SECRET_MISMATCH, credential_id=uuid.uuid4(), **HTTP)
    _write(uow, counter, event)
    with pytest.raises(sa.exc.IntegrityError):
        _write(uow, counter, event)
    assert _count(registry, SecurityEventReason.SECRET_MISMATCH) == 2.0
    row = app.execute(
        "SELECT count(*) FROM agentpay.security_events WHERE correlation_id = %s",
        (event.correlation_id,),
    ).fetchone()
    assert row == (1,)


def test_the_count_survives_a_revoked_insert_privilege(
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """The database refusing the write outright (as if the role were misconfigured): the
    rejection is still counted, which is what an operator alerting on the counter relies on."""
    counter, registry = metrics
    event = _event(SecurityEventReason.UNKNOWN_CREDENTIAL, credential_id=uuid.uuid4(), **HTTP)
    migrator.execute("REVOKE INSERT ON agentpay.security_events FROM agentpay_app")
    try:
        with pytest.raises(sa.exc.ProgrammingError, match="permission denied"):
            _write(uow, counter, event)
    finally:
        migrator.execute("GRANT INSERT ON agentpay.security_events TO agentpay_app")
    assert _count(registry, SecurityEventReason.UNKNOWN_CREDENTIAL) == 1.0
    assert _stored(app, event.id) is None


# --- The lock probe can fail on the real writer path -----------------------------------------


def _register(uow: UnitOfWorkFactory, app: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"qa-se-{tenant_id}"),
    )
    issued = RegisterAgent(
        uow, SystemClock(), UuidV7Generator(), TokenSecretGenerator(), PepperKeyring("k1", KEY, {})
    )(
        AdminContext(tenant_id, Actor.human(uuid.uuid4()), "qa-security-events"),
        name=f"qa-{uuid.uuid4().hex[:8]}",
        scopes=["purchase:read"],
    )
    return issued.agent.credential.credential_id


def _blocked_while_identity_rows_locked(
    postgres: PostgresInstance, credential_id: uuid.UUID, work: Callable[[], None]
) -> tuple[bool, list[BaseException | None]]:
    outcome: list[BaseException | None] = []

    def run() -> None:
        try:
            work()
            outcome.append(None)
        except BaseException as exc:  # reported to the caller
            outcome.append(exc)

    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.agents a JOIN agentpay.agent_credentials c"
            " ON c.tenant_id = a.tenant_id AND c.agent_id = a.id"
            " WHERE c.id = %s FOR UPDATE OF a, c",
            (credential_id,),
        )
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(timeout=LOCK_WAIT_SECONDS)
        blocked = worker.is_alive()
        holder.rollback()
    worker.join(timeout=30)
    assert not worker.is_alive()
    return blocked, outcome


@pytest.mark.parametrize("with_foreign_key", [False, True], ids=["as_migrated", "fk_mutant"])
def test_the_writer_waits_on_identity_rows_only_if_the_table_gains_a_foreign_key(
    with_foreign_key: bool,
    postgres: PostgresInstance,
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """ADR-063. The real writer (``record_security_event`` through the SQL Unit of Work), not a
    stand-in insert. With the schema as migrated it never waits on a locked credential; with a
    temporary foreign key to ``agent_credentials`` (``NOT VALID``, so old rows are not checked)
    the same call waits, so the as-migrated case is a probe that can fail."""
    credential_id = _register(uow, app)
    event = _event(SecurityEventReason.SECRET_MISMATCH, credential_id=credential_id, **HTTP)
    constraint = f"qa_probe_fk_{uuid.uuid4().hex[:8]}"
    if with_foreign_key:
        migrator.execute(
            f"ALTER TABLE agentpay.security_events ADD CONSTRAINT {constraint}"
            " FOREIGN KEY (credential_id) REFERENCES agentpay.agent_credentials (id) NOT VALID"
        )
    try:
        blocked, outcome = _blocked_while_identity_rows_locked(
            postgres, credential_id, lambda: _write(uow, metrics[0], event)
        )
    finally:
        if with_foreign_key:
            migrator.execute(f"ALTER TABLE agentpay.security_events DROP CONSTRAINT {constraint}")
    assert blocked is with_foreign_key
    assert outcome == [None]
    assert _stored(app, event.id) is not None


# --- Nothing secret in any row after the whole file ------------------------------------------


def test_no_event_row_holds_the_marker_secret(app: psycopg.Connection) -> None:
    assert MARKER_SECRET not in _all_event_text(app)
