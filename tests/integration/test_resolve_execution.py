"""Operator resolution of ``RECONCILIATION_REQUIRED`` against PostgreSQL and the real merchant
simulator process (M6-00b; DATA_MODEL §20.9, §20.15; ADR-144; F-111).

Every execution reaches ``RECONCILIATION_REQUIRED`` the way production gets there: the real
execution worker (``max_attempts=1``) meets an ambiguous answer from the real simulator (a lost
response after the effect, a refused service token, a binding mismatch). The simulator's record
is then shaped only through its own API (a call with the same ``execution_id`` and binding, a
scenario), so both databases always hold a state the system can produce. The resolution runs
as ``agentpay_app`` through ``SqlExecutionDispatchStore`` and the HTTP client, and every test
ends with the tenant's reconciliation checks (a)-(e) empty and the simulator's
``effect_count <= 1``. Each test has its own tenant and merchant; executions left unresolved are
consistent ``RECONCILIATION_REQUIRED`` rows, as the worker tests leave them.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg.rows import dict_row

from agentpay.application.dispatch_executions import DispatchOutcome
from agentpay.application.resolve_execution import (
    Evidence,
    RefusalReason,
    Resolution,
    ResolutionOutcome,
    ResolveExecution,
)
from agentpay.domain.execution import ExecutionStatus
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.simulator_client import HttpMerchantSimulator

from .conftest import REPO_ROOT, PostgresInstance
from .simulator_support import RunningSimulator, free_port, migrate, new_token, running_simulator
from .test_execution_worker import (
    AMOUNT,
    Purchase,
    assert_m5_reconciled,
    make_worker,
    set_scenario,
)

pytestmark = pytest.mark.integration

SCRIPT = REPO_ROOT / "scripts" / "agentpay_admin.py"
TIMEOUT_SECONDS = 5.0


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def simulator(
    postgres: PostgresInstance, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[RunningSimulator]:
    migrate(postgres)
    with running_simulator(postgres, tmp_path_factory.mktemp("resolve-simulator")) as running:
        yield running


@pytest.fixture
def purchase(migrator: psycopg.Connection) -> Purchase:
    # The worker scans every tenant: park PENDING rows other modules left due, as the worker
    # tests do, so this module's dispatcher claims only its own purchase.
    with migrator.transaction():
        migrator.execute(
            "UPDATE agentpay.execution_attempts"
            "   SET next_attempt_at = now() + interval '100 years',"
            "       lease_expires_at = CASE WHEN lease_expires_at IS NULL THEN NULL"
            "                               ELSE now() + interval '100 years' END"
            " WHERE status = 'PENDING'"
        )
    # Ten minutes ago: the seed's claim (+10 s) and the worker's fake clock (+1 min) are then in
    # the past when the resolver, like the CLI, stamps the settlement with the wall clock.
    return Purchase(migrator, datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=10))


# --- getting to RECONCILIATION_REQUIRED the production way ---------------------------------------


def to_reconciliation(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator, case: str
) -> None:
    """One dispatch at the bound that ends ambiguous. ``lost_response``: the simulator stores
    ``SUCCEEDED`` and answers after the worker's timeout. ``refused_token``: the simulator never
    sees the call. ``binding_mismatch``: the simulator already holds the ID with another amount."""
    token, timeout = simulator.service_token, TIMEOUT_SECONDS
    if case == "lost_response":
        set_scenario(simulator, purchase.merchant_id, outcome="TIMEOUT", delay_ms=4_000, times=1)
        timeout = 1.0
    elif case == "refused_token":
        token = new_token()
    elif case == "binding_mismatch":
        answer = simulator.service().post("/v1/executions", json=binding(purchase, AMOUNT + 1))
        assert answer.status_code == 200, answer.text
    else:
        raise AssertionError(case)
    worker = make_worker(engine, purchase, simulator.base_url, token, max_attempts=1,
                         timeout_seconds=timeout)  # fmt: skip
    try:
        assert worker.run_until_settled() == [DispatchOutcome.SETTLED]
    finally:
        worker.client.close()
    assert purchase.execution()["status"] == "RECONCILIATION_REQUIRED"
    assert purchase.status() == ("EXECUTING", "CLAIMED", "HELD")


def binding(purchase: Purchase, amount: int = AMOUNT) -> dict[str, Any]:
    return {"execution_id": str(purchase.execution_id), "merchant_id": purchase.merchant_id,
            "amount_minor": amount, "currency": "INR"}  # fmt: skip


def record(simulator: RunningSimulator, purchase: Purchase) -> dict[str, Any] | None:
    response = simulator.admin().get(f"/v1/executions/{purchase.execution_id}")
    if response.status_code == 404:
        return None
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def resolve(
    engine: sa.Engine,
    purchase: Purchase,
    base_url: str,
    token: str,
    *,
    send_if_unknown: bool = False,
) -> Resolution:
    client = HttpMerchantSimulator(base_url, token, TIMEOUT_SECONDS)
    try:
        use_case = ResolveExecution(
            store=SqlExecutionDispatchStore(engine),
            simulator=client,
            clock=SystemClock(),
            ids=UuidV7Generator(),
        )
        return use_case(
            purchase.execution_id,
            send_if_unknown=send_if_unknown,
            correlation_id=f"resolve-test-{uuid.uuid4()}",
        )
    finally:
        client.close()


# --- reading the outcome back --------------------------------------------------------------------


def audit_rows(purchase: Purchase) -> list[dict[str, Any]]:
    with purchase.conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            "SELECT action, actor_type, actor_id, resource_type, resource_id, metadata"
            "  FROM agentpay.audit_events WHERE tenant_id = %s ORDER BY created_at, id",
            (purchase.tenant_id,),
        ).fetchall()


def settled_events(purchase: Purchase) -> list[dict[str, Any]]:
    with purchase.conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            "SELECT event_type, aggregate_id, payload, published_at FROM agentpay.outbox_events"
            " WHERE tenant_id = %s"
            "   AND event_type IN ('execution.succeeded', 'execution.failed')",
            (purchase.tenant_id,),
        ).fetchall()


def snapshot(purchase: Purchase) -> tuple[Any, ...]:
    with purchase.conn.cursor(row_factory=dict_row) as cursor:
        outbox = cursor.execute(
            "SELECT count(*) AS n FROM agentpay.outbox_events WHERE tenant_id = %s",
            (purchase.tenant_id,),
        ).fetchone()
    return (purchase.execution(), purchase.status(), purchase.counters(), audit_rows(purchase),
            outbox)  # fmt: skip


def assert_resolved_once(
    purchase: Purchase, result: Resolution, status: str, evidence: Evidence
) -> dict[str, Any]:
    assert result.outcome is ResolutionOutcome.RESOLVED
    assert (result.status, result.evidence) == (ExecutionStatus(status), evidence)
    row = purchase.execution()
    assert row["status"] == status
    assert row["completed_at"] is not None and row["lease_expires_at"] is None
    assert row["outcome_uncertain"] is True  # left as the worker wrote it (ADR-144 (4))
    succeeded = status == "SUCCEEDED"
    if succeeded:
        assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
        assert purchase.counters() == (0, AMOUNT)
    else:
        assert row["failure_code"] == "MERCHANT_DECLINED"
        assert purchase.status() == ("FAILED", "CONSUMED", "RELEASED")
        assert purchase.counters() == (0, 0)
    audits = audit_rows(purchase)
    assert [(a["action"], a["actor_type"]) for a in audits] == [
        ("execution.reconciliation_required", "system"),
        ("execution.reconciliation_resolved", "operator"),
    ]
    resolved = audits[-1]
    assert resolved["actor_id"] is None
    assert (resolved["resource_type"], resolved["resource_id"]) == (
        "purchase_request",
        purchase.request_id,
    )
    assert resolved["metadata"] == {
        "execution_id": str(purchase.execution_id),
        "grant_id": str(purchase.grant_id),
        "outcome": status,
        "failure_code": None if succeeded else "MERCHANT_DECLINED",
        "simulator_reference": row["simulator_reference"],
        "evidence": evidence.value,
        "reservation_id": str(purchase.reservation_id),
        "reservation_status": "COMMITTED" if succeeded else "RELEASED",
    }
    [event] = settled_events(purchase)
    assert event["event_type"] == ("execution.succeeded" if succeeded else "execution.failed")
    assert event["aggregate_id"] == purchase.request_id
    assert event["payload"]["settled_by"] == "operator"
    assert event["payload"]["execution_id"] == str(purchase.execution_id)
    assert event["published_at"] is None
    return row


def assert_clean(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> dict[str, Any] | None:
    assert_m5_reconciled(engine, purchase)
    held = record(simulator, purchase)
    assert held is None or held["effect_count"] <= 1
    return held


# --- F-111: one case per answer ------------------------------------------------------------------


def test_a_succeeded_record_resolves_success_once_and_a_rerun_changes_nothing(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    to_reconciliation(engine, purchase, simulator, "lost_response")
    held = record(simulator, purchase)
    assert held is not None and held["outcome"] == "SUCCEEDED"

    result = resolve(engine, purchase, simulator.base_url, simulator.service_token)

    row = assert_resolved_once(purchase, result, "SUCCEEDED", Evidence.SIMULATOR_RECORD)
    assert row["simulator_reference"] == held["simulator_reference"]
    assert row["result_recorded_at"] == datetime.fromisoformat(held["recorded_at"])
    after = assert_clean(engine, purchase, simulator)
    assert after is not None
    # The read sent nothing: the worker's lost call is the only request.
    assert (after["effect_count"], after["request_count"]) == (1, 1)

    before = snapshot(purchase)
    again = resolve(engine, purchase, simulator.base_url, simulator.service_token,
                    send_if_unknown=True)  # fmt: skip
    assert (again.outcome, again.status) == (ResolutionOutcome.UNCHANGED, ExecutionStatus.SUCCEEDED)
    assert snapshot(purchase) == before
    assert record(simulator, purchase) == after
    assert_clean(engine, purchase, simulator)


def test_a_declined_record_fails_and_releases_once(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    to_reconciliation(engine, purchase, simulator, "refused_token")
    # The call the simulator never saw is made once more with the same ID and binding.
    set_scenario(simulator, purchase.merchant_id, outcome="PERMANENT")
    answer = simulator.service().post("/v1/executions", json=binding(purchase))
    assert answer.status_code == 200 and answer.json()["outcome"] == "DECLINED"

    result = resolve(engine, purchase, simulator.base_url, simulator.service_token)

    row = assert_resolved_once(purchase, result, "FAILED", Evidence.SIMULATOR_RECORD)
    assert row["simulator_reference"] is None and row["result_recorded_at"] is None
    held = assert_clean(engine, purchase, simulator)
    assert held is not None and (held["effect_count"], held["request_count"]) == (0, 1)


def test_no_record_is_refused_until_send_if_unknown_resends_once(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    to_reconciliation(engine, purchase, simulator, "refused_token")
    assert record(simulator, purchase) is None
    before = snapshot(purchase)

    refused = resolve(engine, purchase, simulator.base_url, simulator.service_token)

    assert (refused.outcome, refused.refusal) == (
        ResolutionOutcome.REFUSED,
        RefusalReason.NO_OUTCOME,
    )
    assert snapshot(purchase) == before  # a missing record never releases the hold
    assert record(simulator, purchase) is None
    assert_clean(engine, purchase, simulator)

    result = resolve(engine, purchase, simulator.base_url, simulator.service_token,
                     send_if_unknown=True)  # fmt: skip

    row = assert_resolved_once(purchase, result, "SUCCEEDED", Evidence.SIMULATOR_RESEND)
    held = assert_clean(engine, purchase, simulator)
    assert held is not None
    assert (held["effect_count"], held["request_count"]) == (1, 1)
    assert held["simulator_reference"] == row["simulator_reference"]


def test_a_record_without_an_outcome_needs_a_definitive_resend(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    to_reconciliation(engine, purchase, simulator, "refused_token")
    set_scenario(simulator, purchase.merchant_id, outcome="TRANSIENT")
    answer = simulator.service().post("/v1/executions", json=binding(purchase))
    assert answer.status_code == 503
    held = record(simulator, purchase)
    assert held is not None and held["outcome"] is None
    before = snapshot(purchase)

    without_flag = resolve(engine, purchase, simulator.base_url, simulator.service_token)
    transient = resolve(engine, purchase, simulator.base_url, simulator.service_token,
                        send_if_unknown=True)  # fmt: skip

    assert without_flag.refusal is RefusalReason.NO_OUTCOME
    assert transient.refusal is RefusalReason.RESEND_NOT_DEFINITIVE
    assert snapshot(purchase) == before
    assert_clean(engine, purchase, simulator)

    set_scenario(simulator, purchase.merchant_id, outcome="PERMANENT")
    result = resolve(engine, purchase, simulator.base_url, simulator.service_token,
                     send_if_unknown=True)  # fmt: skip

    assert_resolved_once(purchase, result, "FAILED", Evidence.SIMULATOR_RESEND)
    held = assert_clean(engine, purchase, simulator)
    assert held is not None and (held["effect_count"], held["request_count"]) == (0, 3)


def test_a_record_with_another_binding_is_refused_even_with_the_flag(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    to_reconciliation(engine, purchase, simulator, "binding_mismatch")
    held = record(simulator, purchase)
    before = snapshot(purchase)

    result = resolve(engine, purchase, simulator.base_url, simulator.service_token,
                     send_if_unknown=True)  # fmt: skip

    assert (result.outcome, result.refusal) == (
        ResolutionOutcome.REFUSED,
        RefusalReason.BINDING_MISMATCH,
    )
    assert snapshot(purchase) == before
    assert record(simulator, purchase) == held  # no re-send reached the simulator
    assert_clean(engine, purchase, simulator)


def test_refused_tokens_and_an_unreachable_simulator_change_nothing(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    to_reconciliation(engine, purchase, simulator, "refused_token")
    before = snapshot(purchase)

    unknown_token = resolve(engine, purchase, simulator.base_url, new_token(),
                            send_if_unknown=True)  # fmt: skip
    # The admin token may read the record (404 here) but not send: 403 on the re-send.
    admin_token = resolve(engine, purchase, simulator.base_url, simulator.admin_token,
                          send_if_unknown=True)  # fmt: skip
    closed = resolve(engine, purchase, f"http://127.0.0.1:{free_port()}",
                     simulator.service_token, send_if_unknown=True)  # fmt: skip

    assert unknown_token.refusal is RefusalReason.AUTH_REJECTED
    assert admin_token.refusal is RefusalReason.RESEND_NOT_DEFINITIVE
    assert closed.refusal is RefusalReason.UNREACHABLE
    assert snapshot(purchase) == before
    assert record(simulator, purchase) is None
    assert_clean(engine, purchase, simulator)


def test_a_pending_execution_is_refused_without_a_simulator_call(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    before = snapshot(purchase)

    result = resolve(engine, purchase, simulator.base_url, simulator.service_token,
                     send_if_unknown=True)  # fmt: skip

    assert (result.outcome, result.refusal) == (
        ResolutionOutcome.REFUSED,
        RefusalReason.STILL_DISPATCHING,
    )
    assert snapshot(purchase) == before
    assert record(simulator, purchase) is None
    # Park it again so no later dispatcher claims this module's purchase.
    with purchase.conn.transaction():
        purchase.conn.execute(
            "UPDATE agentpay.execution_attempts SET next_attempt_at = now() + interval '100 years'"
            " WHERE id = %s",
            (purchase.execution_id,),
        )
    assert_clean(engine, purchase, simulator)


# --- the CLI end to end --------------------------------------------------------------------------


def _run_cli(
    postgres: PostgresInstance, simulator: RunningSimulator, *argv: str
) -> subprocess.CompletedProcess[str]:
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
    environment.update(
        {
            "AGENTPAY_ENVIRONMENT": "test",
            "AGENTPAY_POSTGRES_HOST": postgres.host,
            "AGENTPAY_POSTGRES_PORT": str(postgres.port),
            "AGENTPAY_POSTGRES_DB": "agentpay",
            "AGENTPAY_POSTGRES_APP_PASSWORD": postgres.app_password,
            "AGENTPAY_SIMULATOR_BASE_URL": simulator.base_url,
            "AGENTPAY_SIMULATOR_SERVICE_TOKEN": simulator.service_token,
        }
    )
    return subprocess.run(  # noqa: S603 -- fixed interpreter and script, test-chosen arguments
        [sys.executable, str(SCRIPT), *argv],
        cwd=postgres.workdir,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_the_cli_resolves_refuses_and_never_prints_the_token(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator, postgres: PostgresInstance
) -> None:
    to_reconciliation(engine, purchase, simulator, "refused_token")
    command = ("resolve-execution", str(purchase.execution_id))

    refused = _run_cli(postgres, simulator, *command)
    resolved = _run_cli(postgres, simulator, *command, "--send-if-unknown")
    unchanged = _run_cli(postgres, simulator, *command)
    unknown = _run_cli(postgres, simulator, "resolve-execution", str(uuid.uuid4()))

    assert refused.returncode == 1, refused.stderr
    assert "refused: the simulator has no outcome; nothing was changed" in refused.stderr
    assert resolved.returncode == 0, resolved.stderr
    assert resolved.stdout.startswith(
        f"resolved: SUCCEEDED execution {purchase.execution_id} (evidence simulator_resend)"
    )
    assert unchanged.returncode == 0, unchanged.stderr
    assert unchanged.stdout.startswith(f"unchanged: execution {purchase.execution_id}")
    assert unknown.returncode == 1 and "refused: no such execution" in unknown.stderr
    for run in (refused, resolved, unchanged, unknown):
        assert simulator.service_token not in run.stdout + run.stderr
        assert postgres.app_password not in run.stdout + run.stderr
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    assert len(settled_events(purchase)) == 1
    held = assert_clean(engine, purchase, simulator)
    assert held is not None and (held["effect_count"], held["request_count"]) == (1, 1)
