"""Rate limits over HTTP with a real Redis and PostgreSQL (task M6-06; ADR-145; API_SPEC §1.6
step 3a, §18; FAILURE_MATRIX F-109).

The app is wired as ``apps.api.main.build_app`` wires it, plus a ``redis`` limiter whose
window clock is fixed by the test, so a window boundary is crossed by moving the clock, never
by waiting (Redis key expiry stays real). Agents authenticate with real credentials, humans
with ES256 JWTs. A counter near its limit is set directly in Redis under the key the limiter
must use, which also pins the key format to the verified principal (ADR-145 (1)).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from agentpay.domain.secret import Secret
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.grant_keyring import GrantKeyring
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.rate_limit import (
    RedisWindowCounter,
    rate_limit_key,
    redis_rate_limit_client,
    seconds_to_window_end,
    window_of,
)
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import RateLimitMetrics
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    grant_services,
    identity_admin_services,
    policy_services,
    purchase_services,
)
from apps.api.rate_limits import (
    PRINCIPAL_TYPES,
    RATE_LIMITED_DETAIL,
    FixedWindowCounter,
    RateLimitClass,
    RateLimiter,
)

from .redis_support import (
    REDIS_IMAGE,
    RedisInstance,
    compose_redis_image,
    redis_server,
)
from .test_admin_endpoints_http import KEY, _security_events, engine, settings
from .test_approvals_api import PENDING_AMOUNT, PURCHASES, SettableClock
from .test_create_purchase_request import problem, purchase
from .test_grants_api import GRANT_KEY, GRANT_KEY_ID, GrantsWorld

__all__ = ["engine", "redis_server", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

T0 = 1_798_000_040.0
"""20 s into a UTC minute: ``Retry-After`` is 40 there."""


class EpochClock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def rate_limit_metrics() -> tuple[RateLimitMetrics, CollectorRegistry]:
    registry = CollectorRegistry()
    return RateLimitMetrics(registry, [c.value for c in RateLimitClass], PRINCIPAL_TYPES), registry


def build_limited_app(
    settings: Settings, engine: sa.Engine, counter: FixedWindowCounter, measured: RateLimitMetrics
) -> FastAPI:
    """``build_app`` with the given counter; every use case on the system clock."""

    async def reachable() -> None:
        return None

    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    failures, events = metrics.rejection_record_failures, metrics.security_events
    grant_keyring = GrantKeyring(GRANT_KEY_ID, Secret(GRANT_KEY), {})
    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            events,
            unavailable=metrics.authentication_unavailable,
            record_failures=failures,
            human_verifier=human_token_verifier_from_settings(settings, SystemClock()),
        ),
        identity_admin=identity_admin_services(uow, keyring, failures, events),
        policies=policy_services(uow, failures, events),
        purchases=purchase_services(uow, failures, events),
        grants=grant_services(uow, grant_keyring, failures, events),
        limiter=RateLimiter(counter, measured),
    )


def redis_settings(settings: Settings, instance: RedisInstance) -> Settings:
    return settings.model_copy(
        update={
            "redis_host": instance.host,
            "redis_port": instance.port,
            "rate_limit_backend": "redis",
        }
    )


@dataclass
class Limited:
    world: GrantsWorld
    clock: EpochClock
    redis: RedisInstance
    registry: CollectorRegistry

    def preset(self, limit_class: str, kind: str, principal_id: uuid.UUID, count: int) -> str:
        key = rate_limit_key(limit_class, kind, principal_id, window_of(self.clock.now))
        self.redis.client().set(key, count, ex=120)
        return key

    def count(self, limit_class: str, kind: str, principal_id: uuid.UUID) -> int | None:
        key = rate_limit_key(limit_class, kind, principal_id, window_of(self.clock.now))
        value = self.redis.client().get(key)
        return None if value is None else int(value)

    def limited(self, limit_class: str, kind: str) -> float:
        value = self.registry.get_sample_value(
            "agentpay_rate_limited_total", {"class": limit_class, "principal_type": kind}
        )
        assert value is not None
        return value


@pytest.fixture
def limited(
    settings: Settings, engine: sa.Engine, app: psycopg.Connection, redis_server: RedisInstance
) -> Iterator[Limited]:
    clock = EpochClock(T0)
    configured = redis_settings(settings, redis_server)
    counter = RedisWindowCounter(
        redis_rate_limit_client(configured), configured.rate_limit_redis_timeout_seconds, clock
    )
    measured, registry = rate_limit_metrics()
    app_under_test = build_limited_app(configured, engine, counter, measured)
    with TestClient(app_under_test, raise_server_exceptions=False) as client:
        world = GrantsWorld(client, app, SettableClock(datetime.now(UTC)), engine)
        yield Limited(world, clock, redis_server, registry)


def assert_rate_limited(response: Any, retry_after: int) -> None:
    body = problem(response, 429, "rate_limited")
    assert body == {
        "type": "urn:agentpay:problem:rate-limited",
        "title": "Rate limited",
        "status": 429,
        "detail": RATE_LIMITED_DETAIL,
        "code": "rate_limited",
        "correlation_id": response.headers["x-correlation-id"],
    }
    assert response.headers["retry-after"] == str(retry_after)
    assert response.headers["cache-control"] == "no-store"
    assert not [name for name in response.headers if "ratelimit" in name.lower()]


def audit_rows(app: psycopg.Connection, correlation_id: str) -> list[Any]:
    return app.execute(
        "SELECT action FROM agentpay.audit_events WHERE correlation_id = %s", (correlation_id,)
    ).fetchall()


def cid() -> str:
    return f"it-rl-{uuid.uuid4().hex}"


def test_the_redis_image_is_the_compose_pin() -> None:
    assert compose_redis_image() == REDIS_IMAGE


def test_f109_the_61st_purchase_create_is_429_consumes_nothing_and_the_next_window_admits(
    limited: Limited,
) -> None:
    world = limited.world
    agent_id = uuid.UUID(world.agent_id)
    # 59 refused at validation and one created: all count (§18.3), 60 is the limit.
    for _ in range(59):
        problem(world.post({}, key=f"k-{uuid.uuid4().hex}"), 422, "validation_error")
    created = world.post(purchase(), key=f"k-{uuid.uuid4().hex}")
    assert created.status_code == 201, created.text
    assert limited.count("purchase_create", "agent", agent_id) == 60
    purchases, records = world.purchases(), world.records()
    created_audit = world.audit("purchase_request.created")

    correlation_id = cid()
    over = world.post(purchase(), key="k-after-the-limit", **{"X-Correlation-ID": correlation_id})

    assert_rate_limited(over, seconds_to_window_end(T0))
    assert over.headers["retry-after"] == "40"
    assert (world.purchases(), world.records()) == (purchases, records)
    assert world.audit("purchase_request.created") == created_audit
    assert audit_rows(world.app, correlation_id) == []
    assert _security_events(world.app, correlation_id) == []
    assert limited.limited("purchase_create", "agent") == 1.0
    key = rate_limit_key("purchase_create", "agent", agent_id, window_of(T0))
    assert 0 < int(limited.redis.client().ttl(key)) <= 120

    limited.clock.now = T0 + 40  # the next UTC minute
    again = world.post(purchase(), key="k-after-the-limit")
    assert again.status_code == 201, again.text
    assert len(world.purchases()) == len(purchases) + 1
    assert limited.count("purchase_create", "agent", agent_id) == 1


def test_a_forbidden_call_counts_and_a_429_writes_no_audit_or_security_row(
    limited: Limited,
) -> None:
    world = limited.world
    approver = world.approver_id
    limited.preset("read", "human", approver, 599)
    first = cid()
    # The approver may not list agents: 403, recorded, and counted (the 600th read).
    refused = world.client.get(
        "/v1/agents", headers={**world.human(world.approver), "X-Correlation-ID": first}
    )
    problem(refused, 403, "insufficient_role")
    assert [row[0] for row in audit_rows(world.app, first)] == ["access.denied"]
    assert limited.count("read", "human", approver) == 600

    second = cid()
    over = world.client.get(
        "/v1/agents", headers={**world.human(world.approver), "X-Correlation-ID": second}
    )
    assert_rate_limited(over, 40)
    assert audit_rows(world.app, second) == []
    assert _security_events(world.app, second) == []
    assert limited.limited("read", "human") == 1.0


def test_an_approve_over_the_limit_changes_nothing_and_its_key_works_next_window(
    limited: Limited,
) -> None:
    world = limited.world
    pending = world.pending(secret=world.narrow_secret)
    limited.preset("authority_grant", "human", world.approver_id, 60)
    before = world.state()

    over = world.act("approve", pending["request_id"], key="approve-rl")

    assert_rate_limited(over, 40)
    assert world.state() == before
    assert world.request_row(pending["request_id"])["status"] == "PENDING_APPROVAL"
    limited.clock.now = T0 + 60
    approved = world.act("approve", pending["request_id"], key="approve-rl")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"


def test_rotating_the_credential_does_not_reset_the_agents_count(limited: Limited) -> None:
    world = limited.world
    limited.preset("read", "agent", uuid.UUID(world.agent_id), 600)
    assert_rate_limited(world.client.get("/v1/agents/me", headers=world.bearer()), 40)

    rotated = world.client.post(
        f"/v1/agents/{world.agent_id}/credentials/rotate",
        json={"replaces_credential_id": world.credential_id},
        headers=world.human(world.admin),
    )
    assert rotated.status_code == 201, rotated.text
    new_secret = rotated.json()["credential"]["secret"]

    after = world.client.get("/v1/agents/me", headers=world.bearer(new_secret))
    assert_rate_limited(after, 40)


def test_two_agents_of_one_tenant_have_separate_buckets(limited: Limited) -> None:
    world = limited.world
    limited.preset("read", "agent", uuid.UUID(world.agent_id), 600)
    other = world.client.get("/v1/agents/me", headers=world.bearer(world.narrow_secret))
    assert other.status_code == 200, other.text
    assert other.json()["agent_id"] == world.narrow_agent_id
    assert_rate_limited(world.client.get("/v1/agents/me", headers=world.bearer()), 40)


def test_a_purchase_over_the_threshold_is_unaffected_below_the_limit(limited: Limited) -> None:
    """Limiting is a transport control: under the limit, the business answer is unchanged."""
    world = limited.world
    response = world.post(
        purchase(amount_minor=PENDING_AMOUNT), key=f"k-{uuid.uuid4().hex}",
        secret=world.narrow_secret,
    )  # fmt: skip
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "PENDING_APPROVAL"
    listed = world.client.get(PURCHASES, headers=world.human(world.approver))
    assert listed.status_code == 200, listed.text
    assert limited.count("read", "human", world.approver_id) == 1
    assert limited.count("purchase_create", "agent", uuid.UUID(world.narrow_agent_id)) == 1
