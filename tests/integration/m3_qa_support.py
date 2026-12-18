"""QA helpers for M3 integration tests: committed tenants, agents, buckets and reservations.

Rows are inserted as ``agentpay_app`` (the role the code under test runs as) through an
autocommit psycopg connection, so the janitor's and reconciliation's own connections see them.
Not collected by pytest (no ``test_`` prefix).
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from .conftest import SCHEMA

LIMIT = 1_000_000


def insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    columns = list(row)
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        dict(row),
    )


@dataclass(frozen=True)
class Reservation:
    id: uuid.UUID
    purchase_request_id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    currency: str
    budget_period: date
    amount_minor: int
    expires_at: datetime


@dataclass
class QaAgent:
    """A committed tenant + agent with INR and USD limits. ``earliest`` precedes every row."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    version_id: uuid.UUID
    principal_id: uuid.UUID

    def bucket(
        self,
        *,
        currency: str = "INR",
        created_at: datetime,
        reserved: int = 0,
        committed: int = 0,
        limit: int = LIMIT,
    ) -> uuid.UUID:
        bucket_id = uuid.uuid4()
        with self.conn.transaction():
            insert(self.conn, "budget_buckets", {
                "id": bucket_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "currency": currency, "budget_period": created_at.date(),
                "limit_minor": limit, "reserved_minor": reserved,
                "committed_minor": committed, "created_at": created_at,
                "updated_at": created_at})  # fmt: skip
        return bucket_id

    def purchase(
        self,
        amount: int,
        *,
        currency: str = "INR",
        created_at: datetime,
        decision: str = "AUTHORIZE",
        expires_at: datetime | None = None,
    ) -> uuid.UUID:
        """From M4 (DATA_MODEL §18.3) every non-``DENY`` request carries its reservation's
        deadline. ``expires_at`` defaults to ``NULL`` for a ``DENY`` and to ``created_at`` (the
        value the M4 backfill gives a request with no reservation) otherwise; ``reservation``
        passes the reservation's own deadline."""
        status, reasons = {
            "AUTHORIZE": ("APPROVED", ["WITHIN_POLICY"]),
            "REQUIRE_HUMAN_APPROVAL": ("PENDING_APPROVAL", ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
            "DENY": ("DENIED", ["DAILY_LIMIT_EXCEEDED"]),
        }[decision]
        if decision != "DENY" and expires_at is None:
            expires_at = created_at
        purchase_id = uuid.uuid4()
        insert(self.conn, "purchase_requests", {
            "id": purchase_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
            "merchant_id": "acme", "amount_minor": amount, "currency": currency,
            "purpose": "Buy a cloud credit pack", "description": None, "status": status,
            "decision": decision, "reason_codes": reasons,
            "policy_version_id": self.version_id, "policy_snapshot": Jsonb({"limits": []}),
            "request_hash": b"\x03" * 32, "created_at": created_at,
            "updated_at": created_at, "expires_at": expires_at})  # fmt: skip
        return purchase_id

    def reservation(
        self,
        amount: int,
        *,
        currency: str = "INR",
        created_at: datetime,
        expires_at: datetime,
        status: str = "HELD",
        decision: str = "AUTHORIZE",
    ) -> Reservation:
        """A purchase and its reservation. Counters are the caller's business: build the bucket
        with the matching ``reserved``/``committed`` first. A reservation is born ``HELD``
        (ADR-097), so a terminal one is inserted ``HELD`` and then closed at ``expires_at``."""
        reservation_id = uuid.uuid4()
        with self.conn.transaction():
            purchase_id = self.purchase(
                amount,
                currency=currency,
                created_at=created_at,
                decision=decision,
                expires_at=None if decision == "DENY" else expires_at,
            )
            insert(self.conn, "spending_reservations", {
                "id": reservation_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "purchase_request_id": purchase_id, "currency": currency,
                "budget_period": created_at.date(), "amount_minor": amount, "status": "HELD",
                "expires_at": expires_at, "created_at": created_at,
                "closed_at": None})  # fmt: skip
            if status != "HELD":
                self.conn.execute(
                    "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
                    " WHERE id = %s",
                    (status, expires_at, reservation_id),
                )
        return Reservation(
            reservation_id, purchase_id, self.tenant_id, self.agent_id, currency,
            created_at.date(), amount, expires_at,
        )  # fmt: skip

    def counters(self, *, currency: str = "INR", period: date) -> tuple[int, int]:
        row = self.conn.execute(
            "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
            " WHERE tenant_id = %s AND agent_id = %s AND currency = %s AND budget_period = %s",
            (self.tenant_id, self.agent_id, currency, period),
        ).fetchone()
        assert row is not None
        return int(row[0]), int(row[1])


def make_agent(conn: psycopg.Connection, earliest: datetime) -> QaAgent:
    tenant_id, agent_id, principal_id, policy_id, version_id = (uuid.uuid4() for _ in range(5))
    tag = tenant_id.hex[:12]
    with conn.transaction():
        insert(conn, "tenants", {"id": tenant_id, "name": f"qa-m3-{tag}", "status": "ACTIVE",
                                 "created_at": earliest})  # fmt: skip
        insert(conn, "agents", {"id": agent_id, "tenant_id": tenant_id,
                                "name": f"qa-m3-agent-{tag}", "status": "ACTIVE",
                                "created_at": earliest, "updated_at": earliest,
                                "revoked_at": None})  # fmt: skip
        insert(conn, "human_principals", {"id": principal_id,
                                          "issuer": "https://issuer.example.test",
                                          "subject": f"qa-m3-admin-{tag}",
                                          "created_at": earliest,
                                          "updated_at": earliest})  # fmt: skip
        insert(conn, "spending_policies", {"id": policy_id, "tenant_id": tenant_id,
                                           "agent_id": agent_id, "current_version": 1,
                                           "created_at": earliest,
                                           "updated_at": earliest})  # fmt: skip
        insert(conn, "policy_versions", {"id": version_id, "tenant_id": tenant_id,
                                         "agent_id": agent_id, "policy_id": policy_id,
                                         "version": 1, "allowed_merchants": ["acme"],
                                         "blocked_merchants": [], "valid_until": None,
                                         "content_hash": b"\x02" * 32,
                                         "created_by": principal_id, "effective_at": earliest,
                                         "created_at": earliest})  # fmt: skip
        for currency in ("INR", "USD"):
            insert(conn, "policy_limits", {"tenant_id": tenant_id,
                                           "policy_version_id": version_id,
                                           "currency": currency,
                                           "per_transaction_max_minor": 500_000,
                                           "approval_threshold_minor": 200_000,
                                           "daily_limit_minor": LIMIT})  # fmt: skip
    return QaAgent(conn, tenant_id, agent_id, version_id, principal_id)


def negative_counter_count(conn: psycopg.Connection) -> int:
    row = conn.execute(
        "SELECT count(*) FROM agentpay.budget_buckets"
        " WHERE reserved_minor < 0 OR committed_minor < 0"
    ).fetchone()
    assert row is not None
    return int(row[0])


def statuses(conn: psycopg.Connection, ids: list[uuid.UUID]) -> dict[uuid.UUID, str]:
    rows = conn.execute(
        "SELECT id, status FROM agentpay.spending_reservations WHERE id = ANY(%s)", (ids,)
    ).fetchall()
    return {row[0]: row[1] for row in rows}
