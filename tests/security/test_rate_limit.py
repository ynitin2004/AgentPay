"""Attacks on the rate limiter's bucket (task M6-06; FAILURE_MATRIX F-109; SECURITY T-23;
ADR-145 (1); API_SPEC §18.3, §18.7). In process, no Docker: the ``memory`` backend with a
fixed window clock, behind an authentication stub that maps each bearer value to a verified
principal, so only the limiter's own choice of bucket is under test.

A client must not be able to pick, change or reset its bucket with any header, body, path or
query value; rotating a credential must not reset its agent's count; two agents of one tenant
must not share a bucket; and nothing about the limit may leak in a response.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from agentpay.application.context import RequestOrigin
from agentpay.identity.agents import AgentStatus
from agentpay.identity.principals import AgentPrincipal, HumanPrincipal
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.rate_limit import MemoryWindowCounter
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import RateLimitMetrics
from apps.api.app import create_app
from apps.api.auth import AgentAuthServices
from apps.api.rate_limits import PRINCIPAL_TYPES, RateLimitClass, RateLimiter

TENANT = uuid.UUID("01930000-0000-7000-8000-0000000001a1")
AGENT_A = uuid.UUID("01930000-0000-7000-8000-0000000001b1")
AGENT_B = uuid.UUID("01930000-0000-7000-8000-0000000001b2")
T0 = 1_798_000_040.0
READ_LIMIT = 600


def _agent(agent_id: uuid.UUID, credential_id: uuid.UUID) -> AgentPrincipal:
    return AgentPrincipal(
        tenant_id=TENANT,
        agent_id=agent_id,
        credential_id=credential_id,
        scopes=(Scope.PURCHASE_READ,),
        agent_name=f"agent-{agent_id.hex[:6]}",
        agent_status=AgentStatus.ACTIVE,
        expires_at=datetime(2027, 6, 1, tzinfo=UTC),
    )


PRINCIPALS: dict[bytes, AgentPrincipal] = {
    b"Bearer a-first": _agent(AGENT_A, uuid.uuid4()),
    b"Bearer a-rotated": _agent(AGENT_A, uuid.uuid4()),
    b"Bearer b": _agent(AGENT_B, uuid.uuid4()),
}


class BearerAuthentication:
    def __call__(
        self, values: list[bytes], origin: RequestOrigin
    ) -> AgentPrincipal | HumanPrincipal:
        (value,) = values
        return PRINCIPALS[value]


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def client() -> Iterator[TestClient]:
    async def reachable() -> None:
        return None

    registry = CollectorRegistry()
    limiter = RateLimiter(
        MemoryWindowCounter(Clock()),
        RateLimitMetrics(registry, [c.value for c in RateLimitClass], PRINCIPAL_TYPES),
    )
    services = AgentAuthServices(
        authenticate=BearerAuthentication(),  # type: ignore[arg-type]
        record_rejection=None,  # type: ignore[arg-type]
    )
    app = create_app(
        Settings(environment="test"),
        readiness_checks=[ReadinessCheck("postgres", reachable)],
        agent_auth=services,
        limiter=limiter,
    )
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def _me(client: TestClient, bearer: str, **kwargs: Any) -> int:
    headers = {"Authorization": bearer, **kwargs.pop("headers", {})}
    url = kwargs.pop("url", "/v1/agents/me")
    return client.request("GET", url, headers=headers, **kwargs).status_code


def _use_up(client: TestClient, bearer: str) -> None:
    statuses = {_me(client, bearer) for _ in range(READ_LIMIT)}
    assert statuses == {200}
    assert _me(client, bearer) == 429


@pytest.mark.parametrize(
    "variation",
    [
        {"headers": {"X-Correlation-ID": str(uuid.uuid4())}},
        {"headers": {"Idempotency-Key": "fresh-bucket-please"}},
        {"headers": {"X-Forwarded-For": "198.51.100.77", "X-Real-IP": "198.51.100.78"}},
        {"headers": {"X-Agent-Id": str(AGENT_B), "X-Tenant-Id": str(uuid.uuid4())}},
        {"headers": {"X-RateLimit-Bucket": "other", "RateLimit-Policy": "1000;w=60"}},
        {"url": f"/v1/agents/me?agent_id={AGENT_B}&principal_id={AGENT_B}&window=0"},
        {"content": b'{"agent_id": "' + str(AGENT_B).encode() + b'"}'},
    ],
    ids=[
        "correlation",
        "idempotency",
        "forwarded",
        "identity-headers",
        "limit-headers",
        "query",
        "body",
    ],
)
def test_nothing_the_client_sends_changes_its_bucket(
    client: TestClient, variation: dict[str, Any]
) -> None:
    _use_up(client, "Bearer a-first")
    assert _me(client, "Bearer a-first", **dict(variation)) == 429


def test_rotating_the_credential_does_not_reset_the_count(client: TestClient) -> None:
    _use_up(client, "Bearer a-first")
    assert _me(client, "Bearer a-rotated") == 429


def test_two_agents_of_one_tenant_do_not_share_a_bucket(client: TestClient) -> None:
    _use_up(client, "Bearer a-first")
    assert _me(client, "Bearer b") == 200


def test_a_429_reveals_no_limit_count_class_or_principal(client: TestClient) -> None:
    _use_up(client, "Bearer a-first")
    response = client.get(
        "/v1/agents/me",
        headers={"Authorization": "Bearer a-first", "X-Correlation-ID": "security-rl-cid"},
    )
    assert response.status_code == 429
    assert set(response.json()) == {"type", "title", "status", "detail", "code", "correlation_id"}
    text = response.text + repr(dict(response.headers))
    for leaked in ("600", "601", "read", str(AGENT_A), str(TENANT), "agentpay:rl"):
        assert leaked not in text, leaked
    assert not [name for name in response.headers if "ratelimit" in name.lower()]
    assert 1 <= int(response.headers["retry-after"]) <= 60
