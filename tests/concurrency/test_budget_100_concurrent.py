"""QA M3-02: plan §10 concurrency test 1 (FAILURE_MATRIX C-1, INV-1; DATA_MODEL §17.5, §17.9;
ADR-092, ADR-093), written before the budget code exists.

Daily limit ₹1,00,000 (``10000000`` paise); 100 concurrent ₹2,000 (``200000``) requests, each
inside policy (at or below the approval threshold, so the policy outcome is ``AUTHORIZE``).
Exactly 50 must be admitted (``APPROVED`` with one ``HELD`` reservation) and exactly 50 denied
with ``DAILY_LIMIT_EXCEEDED`` as the only reason. Everything is asserted from the database.

Real HTTP (uvicorn, the production purchase wiring and engine pool) against real PostgreSQL.
The race is forced as in ``test_idempotency_same_key_races``: a separate transaction holds the
agent row until creations are seen waiting at §16.8 step 1, then releases them together. A
sampler on its own connection watches the bucket during the run: its usage must never exceed
the limit, and creations must be seen queued on the bucket row lock (proof of contention there).

``budget_buckets_within_limit`` already makes a stored overspend impossible; the test also
requires that no request ends in a 5xx, i.e. the application never even attempts one (a
constraint violation would surface as 500, lock exhaustion as ``503 budget_busy``).
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from functools import partial
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.infrastructure.settings import Settings
from tests.concurrency.test_idempotency_same_key_races import Server, raced, server
from tests.integration.conftest import PostgresInstance, app
from tests.integration.test_admin_endpoints_http import engine, settings
from tests.integration.test_create_purchase_request import Env, build_purchase_app, purchase

__all__ = ["app", "engine", "server", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

LIMIT = 10_000_000  # ₹1,00,000 in paise
AMOUNT = 200_000  # ₹2,000 in paise
REQUESTS = 100
ADMITTED = LIMIT // AMOUNT  # 50

# DATA_MODEL §17.9 (a), scoped to one tenant: counters vs reservation sums, and INV-1.
RECONCILE_BUCKETS = """
SELECT b.tenant_id, b.agent_id, b.currency, b.budget_period,
       b.limit_minor, b.reserved_minor, b.committed_minor,
       COALESCE(s.held_minor, 0) AS held_sum, COALESCE(s.committed_sum, 0) AS committed_sum
  FROM agentpay.budget_buckets b
  LEFT JOIN (SELECT tenant_id, agent_id, currency, budget_period,
                    sum(amount_minor) FILTER (WHERE status = 'HELD')      AS held_minor,
                    sum(amount_minor) FILTER (WHERE status = 'COMMITTED') AS committed_sum
               FROM agentpay.spending_reservations
              GROUP BY tenant_id, agent_id, currency, budget_period) s
    USING (tenant_id, agent_id, currency, budget_period)
 WHERE b.tenant_id = %(t)s
   AND (b.reserved_minor  <> COALESCE(s.held_minor, 0)
    OR b.committed_minor <> COALESCE(s.committed_sum, 0)
    OR b.reserved_minor + b.committed_minor > b.limit_minor)
"""

# DATA_MODEL §17.9 (b), scoped to one tenant: a DENY with a reservation, or a non-DENY without.
RECONCILE_DECISIONS = """
SELECT pr.tenant_id, pr.id, pr.decision, r.id AS reservation_id
  FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id
 WHERE pr.tenant_id = %(t)s
   AND ((pr.decision = 'DENY' AND r.id IS NOT NULL)
    OR (pr.decision <> 'DENY' AND r.id IS NULL AND pr.created_at >= %(since)s))
"""


def put_policy(env: Env) -> None:
    response = env.client.put(
        f"/v1/agents/{env.agent_id}/policies",
        json={
            "limits": [
                {
                    "currency": "INR",
                    "per_transaction_max_minor": 8_000_000,
                    "daily_limit_minor": LIMIT,
                    "approval_threshold_minor": 2_500_000,
                }
            ],
            "allowed_merchants": ["merchant-flipkart-demo"],
            "base_version": None,
        },
        headers=env.human(env.admin),
    )
    assert response.status_code == 201, response.text


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        environment = Env(client, app)
        put_policy(environment)
        yield environment


class BucketSampler:
    """Polls the agent's buckets and the bucket lock queue from its own connection."""

    def __init__(self, postgres: PostgresInstance, tenant_id: uuid.UUID) -> None:
        self.postgres = postgres
        self.tenant_id = tenant_id
        self.usage: list[tuple[int, int]] = []  # (reserved + committed, limit) per bucket row
        self.max_waiting = 0
        self.errors: list[BaseException] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self) -> BucketSampler:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        self._thread.join(timeout=30)

    def _run(self) -> None:
        try:
            with self.postgres.connect_superuser() as observer:
                observer.autocommit = True
                while not self._stop.is_set():
                    exists = observer.execute(
                        "SELECT to_regclass('agentpay.budget_buckets') IS NOT NULL"
                    ).fetchone()
                    if exists is not None and exists[0]:
                        self.usage.extend(
                            observer.execute(
                                "SELECT reserved_minor + committed_minor, limit_minor"
                                " FROM agentpay.budget_buckets WHERE tenant_id = %s",
                                (self.tenant_id,),
                            ).fetchall()
                        )
                    row = observer.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
                        " AND query ILIKE '%budget_buckets%FOR UPDATE%'"
                    ).fetchone()
                    self.max_waiting = max(self.max_waiting, 0 if row is None else int(row[0]))
                    time.sleep(0.005)
        except BaseException as error:  # reported by the test, never swallowed
            self.errors.append(error)


def test_c1_100_concurrent_requests_against_a_50_request_limit_admit_exactly_50(
    env: Env, server: Server, postgres: PostgresInstance, app: psycopg.Connection
) -> None:
    since = datetime.now(UTC)
    body = json.dumps(purchase(amount_minor=AMOUNT)).encode()
    calls: list[Callable[[], Any]] = [
        partial(server.post, env.secret, f"c1-{i}", body) for i in range(REQUESTS)
    ]

    with BucketSampler(postgres, env.tenant_id) as sampler:
        results, seen = raced(postgres, env.agent_id, calls)

    assert sampler.errors == [], sampler.errors
    assert seen >= 2, "the creations did not contend"
    assert all(not isinstance(r, Exception) for r in results), results
    # No 5xx: neither a constraint violation (500) nor lock exhaustion (503 budget_busy).
    assert Counter(status for status, _, _ in results) == {201: REQUESTS}, [
        (status, content[:300]) for status, _, content in results if status != 201
    ]

    def rows(query: str, *params: object) -> list[dict[str, Any]]:
        with app.cursor(row_factory=dict_row) as cursor:
            return cursor.execute(query, params).fetchall()

    purchases = rows(
        "SELECT id, decision, status, reason_codes, amount_minor, currency"
        " FROM agentpay.purchase_requests WHERE tenant_id = %s",
        env.tenant_id,
    )
    assert len(purchases) == REQUESTS
    outcomes = Counter((p["decision"], p["status"], tuple(p["reason_codes"])) for p in purchases)
    assert outcomes == {
        ("AUTHORIZE", "APPROVED", ("WITHIN_POLICY",)): ADMITTED,
        ("DENY", "DENIED", ("DAILY_LIMIT_EXCEEDED",)): REQUESTS - ADMITTED,
    }, outcomes
    # Each HTTP response says what the database says.
    answered = Counter((json.loads(c)["decision"], json.loads(c)["status"]) for _, _, c in results)
    assert answered == {
        ("AUTHORIZE", "APPROVED"): ADMITTED,
        ("DENY", "DENIED"): REQUESTS - ADMITTED,
    }

    # One bucket for (tenant, agent, INR, today), exactly full, never over.
    [bucket] = rows(
        "SELECT agent_id, currency, budget_period, limit_minor, reserved_minor, committed_minor"
        " FROM agentpay.budget_buckets WHERE tenant_id = %s",
        env.tenant_id,
    )
    assert bucket["agent_id"] == uuid.UUID(env.agent_id)
    assert (bucket["currency"], bucket["limit_minor"]) == ("INR", LIMIT)
    assert (bucket["reserved_minor"], bucket["committed_minor"]) == (LIMIT, 0)

    # One HELD reservation per admitted purchase, none for a denied one.
    reservations = rows(
        "SELECT r.purchase_request_id, r.status, r.amount_minor, r.currency, r.budget_period,"
        "       r.expires_at > r.created_at AS expires_later, p.decision"
        "  FROM agentpay.spending_reservations r"
        "  JOIN agentpay.purchase_requests p ON p.id = r.purchase_request_id"
        " WHERE r.tenant_id = %s",
        env.tenant_id,
    )
    assert len(reservations) == ADMITTED
    assert len({r["purchase_request_id"] for r in reservations}) == ADMITTED
    assert all(
        (r["status"], r["amount_minor"], r["currency"], r["decision"], r["expires_later"])
        == ("HELD", AMOUNT, "INR", "AUTHORIZE", True)
        and r["budget_period"] == bucket["budget_period"]
        for r in reservations
    ), reservations

    # Sampled during the run: queued on the bucket lock, and never over the limit.
    assert sampler.max_waiting >= 2, "no creations were seen waiting on the bucket row lock"
    assert sampler.usage, "the bucket was never observed during the run"
    assert all(used <= limit <= LIMIT for used, limit in sampler.usage), max(sampler.usage)

    # Reconciliation (DATA_MODEL §17.9): any row returned is a failure.
    assert app.execute(RECONCILE_BUCKETS, {"t": env.tenant_id}).fetchall() == []
    assert app.execute(RECONCILE_DECISIONS, {"t": env.tenant_id, "since": since}).fetchall() == []
