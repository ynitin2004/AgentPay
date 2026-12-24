"""TEMPORARY STAND-IN — delete at the M5-03 merge and import ``authorization_grants`` from
``agentpay.infrastructure.db.tables`` instead (M5-05a written in parallel with M5-03).

Columns only, as DATA_MODEL §19.3 names them, on a private ``MetaData`` so nothing that builds
or compares the schema from ``tables.metadata`` ever sees it.
"""

from __future__ import annotations

import sqlalchemy as sa

_metadata = sa.MetaData(schema="agentpay")

authorization_grants = sa.Table(
    "authorization_grants",
    _metadata,
    sa.Column("id", sa.Uuid(), primary_key=True),
    sa.Column("tenant_id", sa.Uuid(), nullable=False),
    sa.Column("agent_id", sa.Uuid(), nullable=False),
    sa.Column("purchase_request_id", sa.Uuid(), nullable=False),
    sa.Column("merchant_id", sa.Text(), nullable=False),
    sa.Column("amount_minor", sa.BigInteger(), nullable=False),
    sa.Column("currency", sa.CHAR(3), nullable=False),
    sa.Column("grant_hash", sa.LargeBinary(), nullable=False),
    sa.Column("hash_key_id", sa.Text(), nullable=False),
    sa.Column("status", sa.Text(), nullable=False),
    sa.Column("expires_at", sa.TIMESTAMP(timezone=True), nullable=False),
    sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False),
    sa.Column("updated_at", sa.TIMESTAMP(timezone=True), nullable=False),
    sa.Column("claimed_at", sa.TIMESTAMP(timezone=True), nullable=True),
    sa.Column("closed_at", sa.TIMESTAMP(timezone=True), nullable=True),
)
