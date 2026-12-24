"""librdkafka client settings built from ``Settings`` (ADR-141; DATA_MODEL §20.6, §20.13).

The producer settings are code constants, not settings: only the bootstrap list comes from the
environment (``AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS``).
"""

from __future__ import annotations

import logging
from typing import Final

from agentpay.infrastructure.settings import Settings

DELIVERY_TIMEOUT_MS: Final = 10_000
"""``message.timeout.ms``. Shorter than the outbox lease by at least ``LEASE_MARGIN_SECONDS``, so
a publisher never re-claims a row whose first delivery could still be acked (ADR-141)."""

LEASE_MARGIN_SECONDS: Final = 5

FLUSH_TIMEOUT_SECONDS: Final = 12.0
"""The producer wrapper's flush bound: longer than the delivery timeout, so every message has its
own report (ack or ``_MSG_TIMED_OUT``) before ``flush`` returns."""

ADMIN_TIMEOUT_SECONDS: Final = 10.0
"""Metadata and topic-creation request bound for ``ensure_topics``."""

LINGER_MS: Final = 5
PARTITIONER: Final = "murmur2_random"
PRODUCER_CLIENT_ID: Final = "agentpay-publisher"
ADMIN_CLIENT_ID: Final = "agentpay-admin"

# Passed as the clients' ``logger`` argument: librdkafka logs (connection refused, broker state)
# go to Python logging instead of raw stderr, so the process's handlers and scrubbing apply.
# They name hosts and ports, never payloads.
LIBRDKAFKA_LOGGER: Final = logging.getLogger("agentpay.broker.librdkafka")

ClientConfig = dict[str, str | int | float | bool]


def bootstrap_servers(settings: Settings) -> str:
    return ",".join(f"{host}:{port}" for host, port in settings.redpanda_brokers)


def producer_config(settings: Settings, *, client_id: str = PRODUCER_CLIENT_ID) -> ClientConfig:
    """The ADR-141 producer: idempotent, ``acks=all``, 10 s delivery timeout. No
    ``transactional.id``: nothing in this package opens a transaction."""
    if settings.outbox_lease_seconds < DELIVERY_TIMEOUT_MS // 1000 + LEASE_MARGIN_SECONDS:
        # Settings already bound the lease from below; this keeps the relation true if either
        # constant moves (a row re-claimed mid-delivery would be published twice on every try).
        raise ValueError(
            "outbox_lease_seconds must be at least the producer delivery timeout + "
            f"{LEASE_MARGIN_SECONDS} s"
        )
    return {
        "bootstrap.servers": bootstrap_servers(settings),
        "client.id": client_id,
        "enable.idempotence": True,
        "acks": "all",
        "message.timeout.ms": DELIVERY_TIMEOUT_MS,
        "linger.ms": LINGER_MS,
        "partitioner": PARTITIONER,
    }


def admin_config(settings: Settings, *, client_id: str = ADMIN_CLIENT_ID) -> ClientConfig:
    return {"bootstrap.servers": bootstrap_servers(settings), "client.id": client_id}
