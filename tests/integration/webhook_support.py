"""Shared pieces for the webhook sender and fan-out tests on real PostgreSQL (task M8-06c).

A ``WebhookWorld`` is one tenant with endpoints whose secrets are sealed by a real
``WebhookSecretBox`` (random key), and a test clock the sender, the store and the reference
receiver (M8-06d, ``apps.webhook_receiver``) all read, so schedule and lease tests move time
instead of sleeping. Endpoint URLs use the listed local host ``hooks.test``, resolved by a stub
to 127.0.0.1. At teardown any of the tenant's deliveries still ``PENDING`` is cancelled as the
table owner, so a later test's claim never picks them up.
"""

from __future__ import annotations

import base64
import secrets
import threading
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.deliver_webhooks import WebhookDeliverer
from agentpay.domain.secret import Secret
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.webhook_delivery_store import SqlWebhookDeliveryStore
from agentpay.infrastructure.webhook_client import HttpWebhookSender, ResolutionFailed
from agentpay.infrastructure.webhook_secret_box import WebhookSecretBox, new_signing_secret
from agentpay.observability.metrics import WebhookSenderMetrics
from apps.webhook_receiver.app import ReceiverConfig, ReceiverServer, create_server
from apps.worker.webhooks import BoxSecretOpener

from .conftest import PostgresInstance

LOCAL_HOST = "hooks.test"
KEY_ID = "test"
ALL_TYPES = [
    "purchase_request.created",
    "grant.issued",
    "execution.requested",
    "execution.succeeded",
]


class TestClock:
    """Starts at the real time (so the receiver's 300 s window holds) and only moves forward."""

    __test__ = False

    def __init__(self) -> None:
        self._now = datetime.now(UTC).replace(microsecond=0)
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now += timedelta(seconds=seconds)

    def set(self, instant: datetime) -> None:
        with self._lock:
            if instant > self._now:
                self._now = instant

    def timestamp(self) -> float:
        return self.now().timestamp()


class MidRandom:
    def uniform(self, a: float, b: float) -> float:
        return (a + b) / 2


class StubResolver:
    def __init__(self, answers: dict[str, Sequence[str]]) -> None:
        self.answers = answers

    def resolve(self, host: str, port: int) -> Sequence[str]:
        if host not in self.answers:
            raise ResolutionFailed("no answer")
        return self.answers[host]


@dataclass
class WebhookWorld:
    postgres: PostgresInstance
    owner: psycopg.Connection
    app: psycopg.Connection
    engine: sa.Engine
    clock: TestClock
    box: WebhookSecretBox
    tenant_id: uuid.UUID
    secrets_by_endpoint: dict[uuid.UUID, Secret] = field(default_factory=dict)
    tenants: list[uuid.UUID] = field(default_factory=list)
    receivers: list[ReceiverServer] = field(default_factory=list)

    def add_tenant(self) -> uuid.UUID:
        tenant_id = uuid.uuid4()
        self.owner.execute(
            "INSERT INTO agentpay.tenants (id, name, status, created_at)"
            " VALUES (%s, %s, 'ACTIVE', %s)",
            (tenant_id, f"webhook-tenant-{tenant_id.hex[:10]}", self.clock.now()),
        )
        self.tenants.append(tenant_id)
        return tenant_id

    def add_endpoint(
        self,
        url: str,
        *,
        tenant_id: uuid.UUID | None = None,
        event_types: Sequence[str] = tuple(ALL_TYPES),
        key_id: str | None = None,
        created_at: datetime | None = None,
    ) -> uuid.UUID:
        tenant = tenant_id or self.tenant_id
        endpoint_id, secret_id = uuid.uuid4(), uuid.uuid4()
        secret = new_signing_secret()
        sealed = self.box.seal(
            tenant_id=tenant, endpoint_id=endpoint_id, secret_id=secret_id, secret=secret
        )
        created = created_at or self.clock.now()
        slot_row = self.app.execute(
            "SELECT coalesce(max(slot), 0) + 1 FROM agentpay.webhook_endpoints"
            " WHERE tenant_id = %s AND status = 'ACTIVE'",
            (tenant,),
        ).fetchone()
        assert slot_row is not None
        self.app.execute(
            "INSERT INTO agentpay.webhook_endpoints (id, tenant_id, url, event_types, status,"
            " slot, secret_id, secret_created_at, secret_ciphertext, secret_key_id, created_at,"
            " updated_at) VALUES (%s, %s, %s, %s, 'ACTIVE', %s, %s, %s, %s, %s, %s, %s)",
            (
                endpoint_id,
                tenant,
                url,
                sorted(event_types),
                slot_row[0],
                secret_id,
                created,
                sealed.ciphertext,
                key_id or sealed.key_id,
                created,
                created,
            ),
        )
        self.secrets_by_endpoint[endpoint_id] = secret
        return endpoint_id

    def add_delivery(self, endpoint_id: uuid.UUID, *, body: str | None = None) -> uuid.UUID:
        delivery_id, event_id = uuid.uuid4(), uuid.uuid4()
        now = self.clock.now()
        self.app.execute(
            "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
            " event_type, body, status, attempt_count, next_attempt_at, created_at)"
            " VALUES (%s, %s, %s, %s, 'purchase_request.created', %s, 'PENDING', 0, %s, %s)",
            (
                delivery_id,
                self.tenant_id,
                endpoint_id,
                event_id,
                body
                or f'{{"webhook_schema_version":1,"event_id":"{event_id}",'
                '"event_type":"purchase_request.created","data":{"amount_minor":100}}',
                now,
                now,
            ),
        )
        return delivery_id

    def delivery(self, delivery_id: uuid.UUID) -> dict[str, Any]:
        cursor = self.app.execute(
            "SELECT * FROM agentpay.webhook_deliveries WHERE id = %s", (delivery_id,)
        )
        row = cursor.fetchone()
        assert row is not None
        assert cursor.description is not None
        return {column.name: value for column, value in zip(cursor.description, row, strict=True)}

    def disable(self, endpoint_id: uuid.UUID) -> int:
        """DATA_MODEL §22.6 W-D in one transaction, as the API's disable runs it (M8-06b)."""
        with psycopg.connect(
            host=self.postgres.host,
            port=self.postgres.port,
            dbname="agentpay",
            user="agentpay_app",
            password=self.postgres.app_password,
        ) as conn:
            now = self.clock.now()
            conn.execute(
                "SELECT id FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND id = %s"
                " FOR UPDATE",
                (self.tenant_id, endpoint_id),
            )
            conn.execute(
                "UPDATE agentpay.webhook_endpoints SET status = 'DISABLED', disabled_at = %s,"
                " updated_at = %s, secret_ciphertext = NULL, secret_key_id = NULL,"
                " previous_secret_id = NULL, previous_secret_ciphertext = NULL,"
                " previous_secret_key_id = NULL, previous_secret_expires_at = NULL"
                " WHERE tenant_id = %s AND id = %s",
                (now, now, self.tenant_id, endpoint_id),
            )
            cancelled = conn.execute(
                "UPDATE agentpay.webhook_deliveries SET status = 'CANCELLED',"
                " next_attempt_at = NULL, completed_at = %s"
                " WHERE tenant_id = %s AND endpoint_id = %s AND status = 'PENDING'",
                (now, self.tenant_id, endpoint_id),
            ).rowcount
            conn.commit()
        return cancelled

    def receiver(self, *, secret_of: uuid.UUID | None = None) -> ReceiverServer:
        server = create_server(
            ReceiverConfig(bind="127.0.0.1", port=0, admin_token=secrets.token_urlsafe(24)),
            wall_clock=self.clock.timestamp,
        )
        if secret_of is not None:
            raw = self.secrets_by_endpoint[secret_of].reveal()
            assert isinstance(raw, str)
            server.state.install_secrets([raw])
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.receivers.append(server)
        return server

    def deliverer(
        self,
        *,
        resolver: StubResolver | None = None,
        timeout_seconds: float = 10,
        metrics: WebhookSenderMetrics | None = None,
    ) -> WebhookDeliverer:
        from prometheus_client import CollectorRegistry

        return WebhookDeliverer(
            store=SqlWebhookDeliveryStore(self.engine),
            sender=HttpWebhookSender(
                local_hosts=frozenset({LOCAL_HOST}),
                resolver=resolver or StubResolver({LOCAL_HOST: ["127.0.0.1"]}),
                timeout_seconds=timeout_seconds,
            ),
            secrets=BoxSecretOpener(self.box),
            clock=self.clock,
            rng=MidRandom(),
            metrics=metrics or WebhookSenderMetrics(CollectorRegistry()),
            lease_seconds=30,
        )


def receiver_url(server: ReceiverServer, host: str = LOCAL_HOST, scheme: str = "http") -> str:
    return f"{scheme}://{host}:{server.server_address[1]}/webhooks"


@pytest.fixture
def world(postgres: PostgresInstance) -> Iterator[WebhookWorld]:
    owner = postgres.connect_migrator()
    app = postgres.connect_app()
    engine = create_app_engine(postgres.settings())
    key = Secret(base64.urlsafe_b64decode(base64.urlsafe_b64encode(secrets.token_bytes(32))))
    world = WebhookWorld(
        postgres=postgres,
        owner=owner,
        app=app,
        engine=engine,
        clock=TestClock(),
        box=WebhookSecretBox(KEY_ID, key),
        tenant_id=uuid.uuid4(),
    )
    world.tenant_id = world.add_tenant()
    try:
        yield world
    finally:
        for server in world.receivers:
            server.shutdown()
            server.server_close()
        owner.execute(
            "UPDATE agentpay.webhook_deliveries SET status = 'CANCELLED', next_attempt_at = NULL,"
            " completed_at = greatest(created_at, now())"
            " WHERE status = 'PENDING' AND tenant_id = ANY(%s)",
            (world.tenants,),
        )
        engine.dispose()
        app.close()
        owner.close()
