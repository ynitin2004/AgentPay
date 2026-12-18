"""QA M3-04: budget races over real HTTP (uvicorn, production wiring) against real PostgreSQL
(FAILURE_MATRIX C-1 variants, INV-1, INV-2; DATA_MODEL §17.5, §17.9; ADR-092, ADR-093).

- Three buckets raced at once: two agents, INR and USD, mixed amounts, approval-threshold
  requests among them. Uniform-amount buckets must admit an exact count; the mixed bucket must
  stay within its limit and every denial must have been necessary (the final headroom is
  smaller than every denied amount, since headroom only shrinks).
- One idempotency key from many threads: one purchase, one reservation, counter = amount.

Races are forced by holding the agents' rows until creations queue at §16.8 step 1. Every test
ends with the DATA_MODEL §17.9 reconciliation queries.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Sequence
from functools import partial
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from agentpay.infrastructure.settings import Settings
from tests.concurrency.test_idempotency_same_key_races import JOIN_SECONDS, Server, server
from tests.integration.conftest import PostgresInstance, app
from tests.integration.test_admin_endpoints_http import engine, settings
from tests.integration.test_create_purchase_budget_qa import (
    assert_reconciled,
    limit_entry,
    put_policy,
)
from tests.integration.test_create_purchase_request import Env, build_purchase_app, purchase

__all__ = ["app", "engine", "server", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        environment = Env(client, app)
        yield environment
    assert_reconciled(app, environment.tenant_id)


def raced_agents(
    postgres: PostgresInstance, agent_ids: list[str], calls: Sequence[Callable[[], Any]]
) -> tuple[list[Any], int]:
    """Run ``calls`` together behind locks on every agent row; return results and how many
    creations were seen queued on them."""
    results: list[Any] = [None] * len(calls)
    gate = threading.Barrier(len(calls))

    def run(index: int) -> None:
        gate.wait()
        try:
            results[index] = calls[index]()
        except Exception as error:  # asserted by the caller
            results[index] = error

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    seen = 0
    with postgres.connect_app() as holder, postgres.connect_superuser() as observer:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.agents WHERE id = ANY(%s) FOR UPDATE",
            ([uuid.UUID(a) for a in agent_ids],),
        )
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 1.2
        while time.monotonic() < deadline and seen < len(calls):
            row = observer.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
                " AND query ILIKE '%agents%FOR SHARE%'"
            ).fetchone()
            seen = 0 if row is None else int(row[0])
            time.sleep(0.02)
        holder.commit()
    for thread in threads:
        thread.join(timeout=JOIN_SECONDS)
        assert not thread.is_alive(), "a request never finished"
    return results, seen


def test_two_agents_two_currencies_mixed_amounts_each_bucket_within_its_limit(
    env: Env, server: Server, postgres: PostgresInstance, app: psycopg.Connection
) -> None:
    a_id, _, a_secret = env.agent_id, env.credential_id, env.secret
    b_id, _, b_secret = env.register()
    put_policy(
        env,
        [
            limit_entry("INR", daily=2_000_000, maximum=8_000_000, threshold=200_000),
            limit_entry("USD", daily=100_000, maximum=50_000, threshold=50_000),
        ],
        None,
        agent_id=a_id,
    )
    put_policy(
        env,
        [limit_entry("INR", daily=1_000_000, maximum=800_000, threshold=250_000)],
        None,
        agent_id=b_id,
    )
    plan: list[tuple[str, str, str, int]] = []  # (agent, secret, currency, amount)
    plan += [(a_id, a_secret, "INR", 250_000)] * 40  # above threshold: PENDING_APPROVAL; 8 fit
    plan += [(a_id, a_secret, "USD", 10_000)] * 30  # 10 fit
    mixed = [100_000, 300_000, 700_000, 50_000, 250_000, 400_000]
    plan += [(b_id, b_secret, "INR", mixed[i % len(mixed)]) for i in range(30)]
    calls = [
        partial(
            server.post,
            secret,
            f"mix-{i}",
            json.dumps(purchase(amount_minor=amount, currency=currency)).encode(),
        )
        for i, (_, secret, currency, amount) in enumerate(plan)
    ]

    results, seen = raced_agents(postgres, [a_id, b_id], calls)

    assert seen >= 2, "the creations did not contend"
    assert all(not isinstance(r, Exception) for r in results), results
    assert Counter(status for status, _, _ in results) == {201: len(plan)}, [
        (status, content[:300]) for status, _, content in results if status != 201
    ]
    bodies = [json.loads(content) for _, _, content in results]
    by_bucket: dict[tuple[str, str], list[tuple[int, dict[str, Any]]]] = defaultdict(list)
    for (agent, _, currency, amount), body in zip(plan, bodies, strict=True):
        assert (body["agent_id"], body["currency"], body["amount_minor"]) == (
            agent,
            currency,
            amount,
        )
        by_bucket[(agent, currency)].append((amount, body))
        if body["decision"] == "DENY":
            assert (body["status"], body["reason_codes"], body["reservation"]) == (
                "DENIED",
                ["DAILY_LIMIT_EXCEEDED"],
                None,
            ), body
        else:
            assert body["reservation"]["status"] == "HELD", body

    def outcomes(key: tuple[str, str]) -> Counter[tuple[str, str]]:
        return Counter((b["decision"], b["status"]) for _, b in by_bucket[key])

    assert outcomes((a_id, "INR")) == {
        ("REQUIRE_HUMAN_APPROVAL", "PENDING_APPROVAL"): 8,
        ("DENY", "DENIED"): 32,
    }
    assert outcomes((a_id, "USD")) == {("AUTHORIZE", "APPROVED"): 10, ("DENY", "DENIED"): 20}

    rows = {
        (str(r[0]), r[1]): (r[2], r[3], r[4])
        for r in app.execute(
            "SELECT agent_id, currency, limit_minor, reserved_minor, committed_minor"
            " FROM agentpay.budget_buckets WHERE tenant_id = %s",
            (env.tenant_id,),
        ).fetchall()
    }
    assert rows[(a_id, "INR")] == (2_000_000, 2_000_000, 0)
    assert rows[(a_id, "USD")] == (100_000, 100_000, 0)
    assert len(rows) == 3
    limit_b, reserved_b, committed_b = rows[(b_id, "INR")]
    admitted_b = [a for a, b in by_bucket[(b_id, "INR")] if b["decision"] != "DENY"]
    denied_b = [a for a, b in by_bucket[(b_id, "INR")] if b["decision"] == "DENY"]
    assert (limit_b, committed_b) == (1_000_000, 0)
    assert reserved_b == sum(admitted_b) <= limit_b
    # Every denial was necessary: headroom only shrinks, so it is now below each denied amount.
    assert denied_b, "the mixed bucket was never contended to its limit"
    assert limit_b - reserved_b < min(denied_b), (limit_b, reserved_b, sorted(denied_b))

    held = app.execute(
        "SELECT count(*) FROM agentpay.spending_reservations WHERE tenant_id = %s"
        " AND status = 'HELD'",
        (env.tenant_id,),
    ).fetchone()
    assert held is not None and held[0] == 8 + 10 + len(admitted_b)


def test_same_key_from_ten_threads_reserves_once(
    env: Env, server: Server, postgres: PostgresInstance, app: psycopg.Connection
) -> None:
    put_policy(env, [limit_entry(daily=10_000_000)], None)
    body = json.dumps(purchase(amount_minor=3_000_000)).encode()
    calls = [partial(server.post, env.secret, "same-key", body) for _ in range(10)]

    results, seen = raced_agents(postgres, [env.agent_id], calls)

    assert seen >= 2, "the creations did not contend"
    assert all(not isinstance(r, Exception) for r in results), results
    assert [status for status, _, _ in results] == [201] * 10, results
    assert len({content for _, _, content in results}) == 1
    assert sum("idempotency-replayed" not in headers for _, headers, _ in results) == 1
    [[purchases]] = app.execute(
        "SELECT count(*) FROM agentpay.purchase_requests WHERE tenant_id = %s", (env.tenant_id,)
    ).fetchall()
    reservations = app.execute(
        "SELECT amount_minor, status FROM agentpay.spending_reservations WHERE tenant_id = %s",
        (env.tenant_id,),
    ).fetchall()
    bucket = app.execute(
        "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets WHERE tenant_id = %s",
        (env.tenant_id,),
    ).fetchall()
    assert (purchases, reservations, bucket) == (1, [(3_000_000, "HELD")], [(3_000_000, 0)])
