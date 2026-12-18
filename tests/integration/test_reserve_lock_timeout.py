"""The bucket lock timeout and rollback of the budget step (task M3-04; FAILURE_MATRIX F-51,
F-52; DATA_MODEL §17.5, §17.13; API_SPEC §2.2 ``budget_busy``; ADR-095 (5)).

A second connection holds the agent's bucket (``FOR UPDATE`` on the row, or an uncommitted
first insert of it) past the create transaction's 2 s ``lock_timeout``. The request must answer
``503 budget_busy`` with ``Retry-After: 1`` and leave nothing behind, so the same key and body
are processed afresh once the bucket is free.
"""

import re
import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from agentpay.application.context import AgentContext
from agentpay.application.create_purchase_request import CreatePurchaseRequest, PurchaseDraft
from agentpay.application.purchase_views import PurchaseRequestView
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.settings import Settings

from .conftest import PostgresInstance
from .test_admin_endpoints_http import engine, settings
from .test_create_purchase_request import Env, build_purchase_app, problem, purchase

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration


def put_policy(env: Env) -> None:
    response = env.client.put(
        f"/v1/agents/{env.agent_id}/policies",
        json={
            "limits": [
                {
                    "currency": "INR",
                    "per_transaction_max_minor": 8_000_000,
                    "daily_limit_minor": 15_000_000,
                    "approval_threshold_minor": 2_500_000,
                }
            ],
            "allowed_merchants": ["merchant-flipkart-demo"],
            "base_version": None,
        },
        headers=env.human(env.admin),
    )
    assert response.status_code == 201, response.text


def state(env: Env) -> dict[str, Any]:
    """Everything a create transaction can write, for before/after comparison."""
    return {
        "purchases": env.rows(
            "SELECT id FROM agentpay.purchase_requests WHERE tenant_id = %s", env.tenant_id
        ),
        "records": env.rows(
            "SELECT id FROM agentpay.idempotency_records WHERE tenant_id = %s", env.tenant_id
        ),
        "created": env.audit("purchase_request.created"),
        "reservations": env.rows(
            "SELECT id FROM agentpay.spending_reservations WHERE tenant_id = %s", env.tenant_id
        ),
        "buckets": env.rows(
            "SELECT id, limit_minor, reserved_minor, committed_minor, updated_at, xmin::text"
            " FROM agentpay.budget_buckets WHERE tenant_id = %s",
            env.tenant_id,
        ),
    }


def assert_busy(response: Any) -> None:
    body = problem(response, 503, "budget_busy")
    assert response.headers["retry-after"] == "1"
    # The detail names no amount, limit or counter (API_SPEC §2.2).
    assert re.search(r"\d", body["detail"]) is None


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        environment = Env(client, app)
        put_policy(environment)
        yield environment


def test_f51_locked_bucket_is_budget_busy_and_nothing_is_created(
    env: Env, postgres: PostgresInstance
) -> None:
    assert env.post(purchase(), key="k-first").status_code == 201
    before = state(env)

    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.budget_buckets WHERE tenant_id = %s FOR UPDATE",
            (env.tenant_id,),
        )
        response = env.post(purchase(), key="k-busy")
        holder.rollback()

    assert_busy(response)
    assert state(env) == before
    assert env.audit("request.rejected") == []
    # The key was not consumed: the same key and body are processed afresh.
    retry = env.post(purchase(), key="k-busy")
    assert retry.status_code == 201, retry.text
    assert "idempotency-replayed" not in retry.headers
    assert retry.json()["reservation"]["status"] == "HELD"
    [bucket] = state(env)["buckets"]
    assert bucket["reserved_minor"] == 4_000_000


def test_f51_uncommitted_first_insert_of_the_bucket_is_budget_busy(
    env: Env, postgres: PostgresInstance
) -> None:
    # Step 5a: the bucket does not exist yet and another transaction is inserting it.
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "INSERT INTO agentpay.budget_buckets (id, tenant_id, agent_id, currency,"
            " budget_period, limit_minor, reserved_minor, committed_minor, created_at,"
            " updated_at) SELECT %s, %s, %s, 'INR', (now() AT TIME ZONE 'UTC')::date,"
            " 15000000, 0, 0, now(), now()",
            (uuid.uuid4(), env.tenant_id, uuid.UUID(env.agent_id)),
        )
        response = env.post(purchase(), key="k-busy")
        holder.rollback()

    assert_busy(response)
    assert state(env) == {
        "purchases": [],
        "records": [],
        "created": [],
        "reservations": [],
        "buckets": [],
    }
    assert env.post(purchase(), key="k-busy").status_code == 201


def test_f52_failure_after_the_reservation_rolls_back_the_counter_and_the_hold(
    env: Env, engine: sa.Engine
) -> None:
    # A failure after step 6a (bucket increment and HELD insert) and before COMMIT.
    assert env.post(purchase(), key="k-first").status_code == 201
    before = state(env)

    def broken(view: PurchaseRequestView) -> bytes:
        assert view.reservation is not None  # the hold was made in this transaction
        raise RuntimeError("renderer failed")

    create = CreatePurchaseRequest(
        sql_unit_of_work_factory(engine),
        SystemClock(),
        UuidV7Generator(),
        broken,
        reservation_ttl_seconds=3600,
    )
    context = AgentContext(
        tenant_id=env.tenant_id,
        agent_id=uuid.UUID(env.agent_id),
        credential_id=uuid.UUID(env.credential_id),
        correlation_id="cid-f52",
    )
    draft = PurchaseDraft(
        merchant_id="merchant-flipkart-demo",
        amount_minor=2_000_000,
        currency="INR",
        purpose="Replacement laptop for the design team",
    )
    with pytest.raises(RuntimeError, match="renderer failed"):
        create(context, "k-f52", draft)

    assert state(env) == before
    retry = env.post(purchase(), key="k-f52")
    assert retry.status_code == 201 and "idempotency-replayed" not in retry.headers
