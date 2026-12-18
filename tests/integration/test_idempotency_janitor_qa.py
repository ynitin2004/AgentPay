"""QA M2-11: the idempotency janitor end to end with ``POST /v1/purchase-requests``
(DATA_MODEL §16.11, ADR-024, ADR-087; API_SPEC §5.2 "Retention").

Records are made by the real endpoint, one is aged past its 24 h by the superuser, and the real
janitor runs as ``agentpay_app`` with the system clock. Only the expired record goes; purchase
requests are never touched; the freed key is a new operation afterwards, the live one replays.
"""

from __future__ import annotations

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.purge_idempotency_records import purge_idempotency_records
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.idempotency_janitor import SqlExpiredIdempotencyRecords

from .test_create_purchase_request import Env, engine, env, purchase, settings

__all__ = ["engine", "env", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration


def age(superuser: psycopg.Connection, env: Env, key: str) -> None:
    superuser.execute(
        "UPDATE agentpay.idempotency_records SET created_at = created_at - interval '25 hours',"
        " expires_at = expires_at - interval '25 hours'"
        " WHERE tenant_id = %s AND idempotency_key = %s",
        (env.tenant_id, key),
    )


def test_janitor_deletes_only_the_expired_record_and_the_key_is_then_reusable(
    env: Env, app: psycopg.Connection, superuser: psycopg.Connection, engine: sa.Engine
) -> None:
    env.put_policy()
    other = Env(env.client, app)
    old = env.post(purchase(), key="jan-old")
    live = env.post(purchase(), key="jan-live")
    other_live = other.post(purchase(), key="jan-old")  # same key, another tenant, live
    assert {r.status_code for r in (old, live, other_live)} == {201}
    age(superuser, env, "jan-old")
    live_before = [r for r in env.records() if r["idempotency_key"] == "jan-live"]
    other_before = other.records()

    purge_idempotency_records(SqlExpiredIdempotencyRecords(engine), SystemClock(), batch_size=500)

    assert [r["idempotency_key"] for r in env.records()] == ["jan-live"]
    assert env.records() == live_before
    assert other.records() == other_before
    assert len(env.purchases()) == 2  # purchases are never deleted

    reused = env.post(purchase(), key="jan-old")
    replayed = env.post(purchase(), key="jan-live")

    assert reused.status_code == 201, reused.text
    assert "idempotency-replayed" not in reused.headers
    assert reused.json()["request_id"] != old.json()["request_id"]
    assert replayed.headers["idempotency-replayed"] == "true"
    assert replayed.content == live.content
    assert len(env.purchases()) == 3
    assert sorted(r["idempotency_key"] for r in env.records()) == ["jan-live", "jan-old"]


def test_a_key_whose_record_expired_but_was_not_purged_accepts_a_different_payload(
    env: Env, superuser: psycopg.Connection
) -> None:
    """Expired is absent whether or not the janitor ran (§5.2): no 409 for a new payload."""
    env.put_policy()
    env.post(purchase(), key="jan-x")
    age(superuser, env, "jan-x")

    response = env.post(purchase(amount_minor=9_000_000), key="jan-x")

    assert response.status_code == 201, response.text
    assert response.json()["decision"] == "DENY"
    assert env.audit("purchase_request.idempotency_conflict") == []
    [record] = env.records()
    assert str(record["resource_id"]) == response.json()["request_id"]
