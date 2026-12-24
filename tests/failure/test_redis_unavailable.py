"""Redis unavailable under the rate limiter (task M6-06; FAILURE_MATRIX F-02; ADR-145 (4);
API_SPEC §18.5). Real Redis and PostgreSQL; the Redis container is stopped, or paused so that
connections stay open and nothing answers (the "slower than 0.2 s" case), in the middle of the
test.

While Redis is unavailable, ``authority_grant`` routes answer ``503 rate_limit_unavailable``
with ``Retry-After: 1`` and change nothing (no state, no idempotency key, no audit row); the
other three classes proceed unlimited and give their normal answers. Limiting resumes on the
first call after Redis answers again (nothing to rebuild).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from agentpay.infrastructure.rate_limit import RedisWindowCounter, redis_rate_limit_client
from agentpay.infrastructure.settings import Settings
from apps.api.rate_limits import RATE_LIMIT_UNAVAILABLE_DETAIL
from tests.integration.redis_support import RedisInstance, disposable_redis
from tests.integration.test_admin_endpoints_http import _security_events, engine, settings
from tests.integration.test_approvals_api import SettableClock
from tests.integration.test_create_purchase_request import problem, purchase
from tests.integration.test_grants_api import GrantsWorld
from tests.integration.test_rate_limits import (
    audit_rows,
    build_limited_app,
    cid,
    rate_limit_metrics,
    redis_settings,
)

__all__ = ["disposable_redis", "engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration


@dataclass
class Outage:
    world: GrantsWorld
    redis: RedisInstance
    registry: CollectorRegistry

    def unavailable(self, limit_class: str, outcome: str) -> float:
        value = self.registry.get_sample_value(
            "agentpay_rate_limit_unavailable_total", {"class": limit_class, "outcome": outcome}
        )
        assert value is not None
        return value


@pytest.fixture
def outage(
    settings: Settings,
    engine: sa.Engine,
    app: psycopg.Connection,
    disposable_redis: RedisInstance,
) -> Iterator[Outage]:
    configured = redis_settings(settings, disposable_redis)
    counter = RedisWindowCounter(
        redis_rate_limit_client(configured), configured.rate_limit_redis_timeout_seconds
    )
    measured, registry = rate_limit_metrics()
    with TestClient(
        build_limited_app(configured, engine, counter, measured), raise_server_exceptions=False
    ) as client:
        world = GrantsWorld(client, app, SettableClock(datetime.now(UTC)), engine)
        yield Outage(world, disposable_redis, registry)


def assert_refused(response: Any, app: psycopg.Connection) -> None:
    body = problem(response, 503, "rate_limit_unavailable")
    assert body == {
        "type": "urn:agentpay:problem:rate-limit-unavailable",
        "title": "Rate limiting unavailable",
        "status": 503,
        "detail": RATE_LIMIT_UNAVAILABLE_DETAIL,
        "code": "rate_limit_unavailable",
        "correlation_id": response.headers["x-correlation-id"],
    }
    assert response.headers["retry-after"] == "1"
    assert not [name for name in response.headers if "ratelimit" in name.lower()]
    correlation_id = response.headers["x-correlation-id"]
    assert audit_rows(app, correlation_id) == []
    assert _security_events(app, correlation_id) == []


def _with_cid(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "X-Correlation-ID": cid()}


def test_redis_down_refuses_authority_grant_and_allows_the_rest(outage: Outage) -> None:
    world = outage.world
    # Prepared while Redis is up: a pending request, and an issued grant to revoke later.
    pending = world.pending()
    to_deny = world.pending()
    grant = world.issued(world.approved())
    assert outage.redis.client().keys("agentpay:rl:v1:*"), "the limiter never reached Redis"

    outage.redis.stop()
    before = world.state()

    # authority_grant: refused, nothing changed, the key unused.
    approve = world.act("approve", pending["request_id"], key="approve-outage")
    assert_refused(approve, world.app)
    assert world.state() == before
    register = world.client.post(
        "/v1/agents",
        json={"name": f"agent-{uuid.uuid4().hex[:8]}", "scopes": ["purchase:read"]},
        headers=_with_cid(world.human(world.admin)),
    )
    assert_refused(register, world.app)
    issue = world.issue(world.approved(), headers=_with_cid(world.bearer()))
    assert_refused(issue, world.app)
    assert outage.unavailable("authority_grant", "refused") == 3.0

    # authority_removal, purchase_create and read: normal answers.
    denied = world.act("deny", to_deny["request_id"], key="deny-outage")
    assert denied.status_code == 200, denied.text
    assert denied.json()["status"] == "DENIED"
    revoked = world.client.post(
        f"/v1/authorizations/{grant['grant_id']}/revoke", headers=world.bearer()
    )
    assert revoked.status_code == 200, revoked.text
    created = world.post(purchase(), key=f"k-{uuid.uuid4().hex}")
    assert created.status_code == 201, created.text
    read = world.client.get(
        f"/v1/purchase-requests/{pending['request_id']}", headers=world.human(world.approver)
    )
    assert read.status_code == 200, read.text
    assert read.json()["status"] == "PENDING_APPROVAL"
    assert not [name for name in read.headers if "ratelimit" in name.lower()]

    assert outage.unavailable("authority_removal", "allowed") == 2.0
    # world.approved() above created one more purchase while Redis was down.
    assert outage.unavailable("purchase_create", "allowed") == 2.0
    assert outage.unavailable("read", "allowed") == 1.0
    for limit_class in ("authority_removal", "purchase_create", "read"):
        assert outage.unavailable(limit_class, "refused") == 0.0


def test_a_redis_that_does_not_answer_in_time_counts_as_down_and_limiting_resumes(
    outage: Outage,
) -> None:
    world = outage.world
    pending = world.pending()
    outage.redis.pause()
    try:
        started = time.monotonic()
        approve = world.act("approve", pending["request_id"], key="approve-paused")
        elapsed = time.monotonic() - started
        assert_refused(approve, world.app)
        # Bounded by the 0.2 s Redis timeout plus the request's own work, never a hang.
        assert elapsed < 5, elapsed
        read = world.client.get("/v1/agents/me", headers=world.bearer())
        assert read.status_code == 200, read.text
        assert outage.unavailable("read", "allowed") == 1.0
    finally:
        outage.redis.unpause()

    approved = world.act("approve", pending["request_id"], key="approve-paused")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"
    assert outage.unavailable("authority_grant", "refused") == 1.0
