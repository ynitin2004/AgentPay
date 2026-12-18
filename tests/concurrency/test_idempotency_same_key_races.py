"""QA M2-10: plan §10 concurrency tests 2 and 3 over real HTTP against real PostgreSQL
(API_SPEC §5.2 "Concurrent first use"; DATA_MODEL §16.8; FAILURE_MATRIX F-45).

A uvicorn server runs the production purchase wiring; many client threads, each on its own
connection, send ``POST /v1/purchase-requests`` with one ``Idempotency-Key``. The race is forced:
a separate transaction holds the agent row ``FOR UPDATE`` until the creations are seen waiting
at §16.8 step 1 (``FOR SHARE``), then releases it so they reach the claim together. The release
comes well inside the 2 s ``lock_timeout``.

Every test ends with ``INVARIANT_SQL`` over the tenant: any row returned is a broken invariant.
"""

from __future__ import annotations

import http.client
import json
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
import uvicorn
from fastapi.testclient import TestClient

from agentpay.infrastructure.settings import Settings
from tests.integration.conftest import PostgresInstance, app
from tests.integration.test_admin_endpoints_http import engine, settings
from tests.integration.test_create_purchase_request import Env, build_purchase_app, purchase

__all__ = ["app", "engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

CONTENDERS = 12
JOIN_SECONDS = 60

INVARIANT_SQL = """
SELECT 'purchase without exactly one created audit row in its transaction' AS problem, p.id::text
  FROM agentpay.purchase_requests p
 WHERE p.tenant_id = %(t)s
   AND (SELECT count(*) FROM agentpay.audit_events a
         WHERE a.tenant_id = p.tenant_id AND a.resource_id = p.id
           AND a.action = 'purchase_request.created' AND a.xmin = p.xmin) <> 1
UNION ALL
SELECT 'record not matching its purchase', r.id::text
  FROM agentpay.idempotency_records r
  LEFT JOIN agentpay.purchase_requests p
         ON p.id = r.resource_id AND p.tenant_id = r.tenant_id AND p.agent_id = r.agent_id
        AND p.request_hash = r.request_hash AND p.xmin = r.xmin
 WHERE r.tenant_id = %(t)s
   AND (p.id IS NULL OR r.response_status IS DISTINCT FROM 201 OR r.response_body IS NULL)
UNION ALL
SELECT 'purchase without its idempotency record', p.id::text
  FROM agentpay.purchase_requests p
 WHERE p.tenant_id = %(t)s
   AND NOT EXISTS (SELECT 1 FROM agentpay.idempotency_records r WHERE r.resource_id = p.id)
UNION ALL
SELECT 'status outside the M2 set', p.id::text
  FROM agentpay.purchase_requests p
 WHERE p.tenant_id = %(t)s AND p.status NOT IN ('DENIED', 'PENDING_APPROVAL', 'APPROVED')
"""


async def _reachable() -> None:
    return None


class Server:
    def __init__(self, port: int) -> None:
        self.port = port

    def post(self, secret: str, key: str, body: bytes) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=JOIN_SECONDS)
        try:
            connection.request(
                "POST",
                "/v1/purchase-requests",
                body=body,
                headers={
                    "Authorization": f"Bearer {secret}",
                    "Idempotency-Key": key,
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            content = response.read()
            headers = {k.lower(): v for k, v in response.getheaders()}
            return response.status, headers, content
        finally:
            connection.close()


@pytest.fixture
def server(settings: Settings, engine: sa.Engine) -> Iterator[Server]:
    uv = uvicorn.Server(
        uvicorn.Config(
            build_purchase_app(settings, engine),
            host="127.0.0.1",
            port=0,
            log_config=None,
            access_log=False,
            backlog=512,
        )
    )
    thread = threading.Thread(target=uv.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not uv.started:
        assert thread.is_alive() and time.monotonic() < deadline, "uvicorn did not start"
        time.sleep(0.05)
    try:
        yield Server(uv.servers[0].sockets[0].getsockname()[1])
    finally:
        uv.should_exit = True
        thread.join(timeout=30)


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        environment = Env(client, app)
        environment.put_policy()
        yield environment
    problems = app.execute(INVARIANT_SQL, {"t": environment.tenant_id}).fetchall()
    assert problems == [], problems


def encode(body: dict[str, Any]) -> bytes:
    return json.dumps(body).encode()


def raced(
    postgres: PostgresInstance, agent_id: str, calls: list[Callable[[], Any]]
) -> tuple[list[Any], int]:
    """Run ``calls`` together behind the agent row lock; return results and how many creations
    were seen waiting on it (proof that they contended)."""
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
            "SELECT 1 FROM agentpay.agents WHERE id = %s FOR UPDATE", (uuid.UUID(agent_id),)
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


def test_c2_same_key_same_payload_creates_one_request_and_every_response_is_identical(
    env: Env, server: Server, postgres: PostgresInstance
) -> None:
    body = encode(purchase(amount_minor=2_500_001))
    calls = [lambda: server.post(env.secret, "c2-key", body) for _ in range(CONTENDERS)]

    results, seen = raced(postgres, env.agent_id, calls)

    assert seen >= 2, "the creations did not contend"
    assert all(not isinstance(r, Exception) for r in results), results
    assert [status for status, _, _ in results] == [201] * CONTENDERS, results
    bodies = {content for _, _, content in results}
    assert len(bodies) == 1
    fresh = [h for _, h, _ in results if "idempotency-replayed" not in h]
    assert len(fresh) == 1
    assert all(h.get("idempotency-replayed") == "true" for _, h, _ in results if h not in fresh)
    assert len({h["location"] for _, h, _ in results}) == 1
    # From the database: one purchase, one record holding exactly the bytes every caller got.
    [row] = env.purchases()
    [record] = env.records()
    assert bytes(record["response_body"]) == bodies.pop()
    assert record["resource_id"] == row["id"]
    assert len(env.audit("purchase_request.created")) == 1
    assert env.audit("purchase_request.idempotency_conflict") == []


def test_c3_same_key_different_payloads_create_one_request_and_the_rest_conflict(
    env: Env, server: Server, postgres: PostgresInstance
) -> None:
    calls = [
        (
            lambda amount=amount: server.post(
                env.secret, "c3-key", encode(purchase(amount_minor=amount))
            )
        )
        for amount in range(1_000_000, 1_000_000 + CONTENDERS)
    ]

    results, seen = raced(postgres, env.agent_id, calls)

    assert seen >= 2, "the creations did not contend"
    statuses = sorted(status for status, _, _ in results)
    assert statuses == [201] + [409] * (CONTENDERS - 1), results
    codes = {json.loads(c)["code"] for s, _, c in results if s == 409}
    assert codes == {"idempotency_key_conflict"}
    [winner] = [json.loads(c) for s, _, c in results if s == 201]
    [row] = env.purchases()
    assert str(row["id"]) == winner["request_id"]
    assert row["amount_minor"] == winner["amount_minor"]
    assert len(env.records()) == 1
    conflicts = env.audit("purchase_request.idempotency_conflict")
    assert len(conflicts) == CONTENDERS - 1
    assert {c["resource_id"] for c in conflicts} == {row["id"]}


def test_mixed_payloads_on_one_key_replay_or_conflict_by_hash(
    env: Env, server: Server, postgres: PostgresInstance
) -> None:
    same, other = encode(purchase()), encode(purchase(amount_minor=7))
    bodies = [same if i % 2 == 0 else other for i in range(CONTENDERS)]
    calls = [(lambda b=b: server.post(env.secret, "mix-key", b)) for b in bodies]

    results, _ = raced(postgres, env.agent_id, calls)

    assert all(status in (201, 409) for status, _, _ in results), results
    [row] = env.purchases()
    winner = same if row["amount_minor"] == 2_000_000 else other
    for (status, _, content), sent in zip(results, bodies, strict=True):
        if sent == winner:
            assert status == 201
        else:
            assert (status, json.loads(content)["code"]) == (409, "idempotency_key_conflict")


def test_a_claim_held_past_the_lock_timeout_is_409_in_progress_and_writes_nothing(
    env: Env, server: Server, postgres: PostgresInstance
) -> None:
    """§16.8 step 3: waiting more than 2 s on another transaction's claim of the same key."""
    body = encode(purchase())
    with postgres.connect_app() as holder:
        holder.autocommit = False
        # An uncommitted claim of the same scope (its deferred resource FK is never checked:
        # this transaction rolls back).
        holder.execute(
            "INSERT INTO agentpay.idempotency_records (id, tenant_id, agent_id, operation,"
            " idempotency_key, request_hash, resource_id, created_at, expires_at)"
            " VALUES (%s, %s, %s, 'purchase_request.create', 'held-key', %s, %s, now(),"
            " now() + interval '24 hours')",
            (uuid.uuid4(), env.tenant_id, uuid.UUID(env.agent_id), b"\x00" * 32, uuid.uuid4()),
        )
        started = time.monotonic()
        results = [None] * 4

        def run(index: int) -> None:
            results[index] = server.post(env.secret, "held-key", body)  # type: ignore[call-overload]

        threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=JOIN_SECONDS)
        elapsed = time.monotonic() - started
        holder.rollback()

    for status, headers, content in results:  # type: ignore[misc]
        assert (status, json.loads(content)["code"]) == (409, "idempotency_in_progress")
        assert headers["retry-after"] == "1"
    assert elapsed >= 2
    assert env.purchases() == [] and env.records() == []
    # The key was never consumed: the retry is the first use.
    status, headers, _ = server.post(env.secret, "held-key", body)
    assert status == 201 and "idempotency-replayed" not in headers
