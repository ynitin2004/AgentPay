"""Webhook-endpoint races on real PostgreSQL (task M8-06b; DATA_MODEL §22.6, §22.9; FAILURE_MATRIX
F-127, F-128; invariants WH-1 to WH-4, WH-8).

Every contender is a real use case on its own pooled connection, released together by a
barrier. Nothing is mocked: the limit and URL rules are the partial unique indexes with the
savepoint retry, and rotation and disable serialise on the endpoint row lock.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest
import sqlalchemy as sa

from agentpay.application.context import AdminContext
from agentpay.application.disable_webhook_endpoint import DisableWebhookEndpoint
from agentpay.application.errors import (
    WebhookEndpointDisabledError,
    WebhookEndpointLimitReachedError,
    WebhookEndpointUrlConflictError,
    WebhookSecretRotationConflictError,
)
from agentpay.application.register_webhook_endpoint import RegisterWebhookEndpoint
from agentpay.application.rotate_webhook_secret import RotateWebhookSecret
from agentpay.application.webhook_views import IssuedWebhookEndpoint, WebhookEndpointView
from agentpay.audit.records import Actor
from agentpay.domain.secret import Secret
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.webhook_secret_box import SigningSecrets, WebhookSecretBox
from tests.integration.conftest import PostgresInstance

pytestmark = pytest.mark.integration

BOX = WebhookSecretBox("race-1", Secret(bytes(range(32))))
TYPES = ["execution.succeeded"]


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    # A pool large enough for every contender to hold its own connection at once.
    engine = sa.create_engine(
        postgres.settings().app_database_url(),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
        pool_size=16,
        max_overflow=0,
    )
    try:
        yield engine
    finally:
        engine.dispose()


@dataclass
class Harness:
    postgres: PostgresInstance
    engine: sa.Engine

    def tenant(self) -> AdminContext:
        tenant_id = uuid.uuid4()
        with self.postgres.connect_app() as app:
            app.execute(
                "INSERT INTO agentpay.tenants (id, name, status, created_at)"
                " VALUES (%s, %s, 'ACTIVE', now())",
                (tenant_id, f"webhook-race-{tenant_id}"),
            )
        return AdminContext(tenant_id, Actor.human(uuid.uuid4()), "webhook-race")

    def register(self) -> RegisterWebhookEndpoint:
        return RegisterWebhookEndpoint(
            sql_unit_of_work_factory(self.engine),
            SystemClock(),
            UuidV7Generator(),
            SigningSecrets(),
            BOX,
            local_hosts=frozenset(),
        )

    def rotate(self) -> RotateWebhookSecret:
        return RotateWebhookSecret(
            sql_unit_of_work_factory(self.engine),
            SystemClock(),
            UuidV7Generator(),
            SigningSecrets(),
            BOX,
        )

    def disable(self) -> DisableWebhookEndpoint:
        return DisableWebhookEndpoint(
            sql_unit_of_work_factory(self.engine), SystemClock(), UuidV7Generator()
        )

    def rows(self, sql: str, *params: object) -> list[tuple[Any, ...]]:
        with self.postgres.connect_app() as app:
            return app.execute(sql, params).fetchall()


@pytest.fixture
def h(postgres: PostgresInstance, engine: sa.Engine) -> Harness:
    return Harness(postgres, engine)


def _race(calls: list[Callable[[], object]]) -> list[object]:
    """Run every call at once; each result is the return value or the raised exception."""
    barrier = threading.Barrier(len(calls))
    results: list[object] = [None] * len(calls)

    def run(index: int) -> None:
        barrier.wait()
        try:
            results[index] = calls[index]()
        except Exception as error:
            results[index] = error

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(thread.is_alive() for thread in threads)
    return results


def _url() -> str:
    return f"https://race-{uuid.uuid4().hex[:12]}.example.com/hook"


def test_f127_eleven_creates_with_nine_active_admit_exactly_one(h: Harness) -> None:
    context = h.tenant()
    register = h.register()
    for _ in range(9):
        register(context, url=_url(), event_types=TYPES)

    results = _race([lambda: register(context, url=_url(), event_types=TYPES) for _ in range(11)])

    created = [r for r in results if isinstance(r, IssuedWebhookEndpoint)]
    refused = [r for r in results if isinstance(r, WebhookEndpointLimitReachedError)]
    assert (len(created), len(refused)) == (1, 10), results
    slots = h.rows(
        "SELECT slot FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND status = 'ACTIVE'"
        " ORDER BY slot",
        context.tenant_id,
    )
    assert [slot for (slot,) in slots] == list(range(1, 11))
    audits = h.rows(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'webhook_endpoint.created'",
        context.tenant_id,
    )
    assert audits == [(10,)]


def test_f127_creates_from_empty_take_distinct_slots(h: Harness) -> None:
    # Ten concurrent creates into an empty tenant all succeed through the savepoint retry.
    context = h.tenant()
    register = h.register()

    results = _race([lambda: register(context, url=_url(), event_types=TYPES) for _ in range(10)])

    assert all(isinstance(r, IssuedWebhookEndpoint) for r in results), results
    slots = h.rows(
        "SELECT slot FROM agentpay.webhook_endpoints WHERE tenant_id = %s ORDER BY slot",
        context.tenant_id,
    )
    assert [slot for (slot,) in slots] == list(range(1, 11))


def test_f127_two_creates_of_the_same_url_admit_one(h: Harness) -> None:
    context = h.tenant()
    register = h.register()
    url = _url()

    results = _race([lambda: register(context, url=url, event_types=TYPES) for _ in range(2)])

    assert sorted(type(r).__name__ for r in results) == sorted(
        [IssuedWebhookEndpoint.__name__, WebhookEndpointUrlConflictError.__name__]
    ), results
    assert h.rows(
        "SELECT count(*) FROM agentpay.webhook_endpoints WHERE tenant_id = %s", context.tenant_id
    ) == [(1,)]


def test_rotation_races(h: Harness) -> None:
    """F-128: two rotations naming the same secret admit one; at most two secrets stored."""
    context = h.tenant()
    created = h.register()(context, url=_url(), event_types=TYPES)
    endpoint_id = created.endpoint.webhook_endpoint_id
    first_secret = created.endpoint.secret_id
    rotate = h.rotate()

    results = _race(
        [lambda: rotate(context, endpoint_id, current_secret_id=first_secret) for _ in range(2)]
    )

    rotated = [r for r in results if isinstance(r, IssuedWebhookEndpoint)]
    conflicts = [r for r in results if isinstance(r, WebhookSecretRotationConflictError)]
    assert (len(rotated), len(conflicts)) == (1, 1), results
    ((secret_id, previous_id),) = h.rows(
        "SELECT secret_id, previous_secret_id FROM agentpay.webhook_endpoints"
        " WHERE tenant_id = %s AND id = %s",
        context.tenant_id,
        endpoint_id,
    )
    assert (secret_id, previous_id) == (rotated[0].endpoint.secret_id, first_secret)


def test_rotation_racing_a_disable(h: Harness) -> None:
    """F-128: whichever commits first, the row ends DISABLED with no ciphertext, and a rotation
    that lost the lock is 409 webhook_endpoint_disabled."""
    for _ in range(5):
        _rotate_against_disable(h)


def _rotate_against_disable(h: Harness) -> None:
    context = h.tenant()
    created = h.register()(context, url=_url(), event_types=TYPES)
    endpoint_id = created.endpoint.webhook_endpoint_id
    rotate, disable = h.rotate(), h.disable()

    results = _race(
        [
            lambda: rotate(context, endpoint_id, current_secret_id=created.endpoint.secret_id),
            lambda: disable(context, endpoint_id),
        ]
    )

    rotation, disabled = results
    assert isinstance(disabled, WebhookEndpointView), results
    assert isinstance(rotation, IssuedWebhookEndpoint | WebhookEndpointDisabledError), results
    ((status, current, previous, previous_id),) = h.rows(
        "SELECT status, secret_ciphertext, previous_secret_ciphertext, previous_secret_id"
        " FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND id = %s",
        context.tenant_id,
        endpoint_id,
    )
    assert (status, current, previous, previous_id) == ("DISABLED", None, None, None)
    rotate_audits = h.rows(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'webhook_endpoint.secret_rotated'",
        context.tenant_id,
    )
    assert rotate_audits == [(1 if isinstance(rotation, IssuedWebhookEndpoint) else 0,)]


def test_disable_racing_a_delivery_insert_leaves_nothing_pending(h: Harness) -> None:
    """WH-8 from the API side: a PENDING delivery committed before the disable is cancelled by
    it; concurrent disables write one audit row."""
    context = h.tenant()
    created = h.register()(context, url=_url(), event_types=TYPES)
    endpoint_id = created.endpoint.webhook_endpoint_id
    with h.postgres.connect_app() as app:
        for _ in range(3):
            app.execute(
                "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
                " event_type, body, status, attempt_count, next_attempt_at, created_at)"
                " VALUES (%s, %s, %s, %s, 'execution.succeeded', '{}', 'PENDING', 0, now(), now())",
                (uuid.uuid4(), context.tenant_id, endpoint_id, uuid.uuid4()),
            )
    disable = h.disable()

    results = _race([lambda: disable(context, endpoint_id) for _ in range(4)])

    assert all(isinstance(r, WebhookEndpointView) for r in results), results
    assert h.rows(
        "SELECT status, count(*) FROM agentpay.webhook_deliveries WHERE tenant_id = %s"
        " GROUP BY status",
        context.tenant_id,
    ) == [("CANCELLED", 3)]
    assert h.rows(
        "SELECT metadata->>'cancelled_delivery_count' FROM agentpay.audit_events"
        " WHERE tenant_id = %s AND action = 'webhook_endpoint.disabled'",
        context.tenant_id,
    ) == [("3",)]
