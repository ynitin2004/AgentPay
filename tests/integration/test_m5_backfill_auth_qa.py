"""QA M5 pass A: a credential issued before the M5 upgrade works after it (F-96, ADR-133;
M5-05a acceptance "a credential created before the M5 upgrade (seeded at the M4 revision, then
upgraded) authenticates and issues a grant with its backfilled ``execution:create``").

``test_m5_migration.py`` checks the stored scopes after the backfill; this checks the part
that needs code: the repository maps stored scopes through ``Scope(...)``, so a backfilled
credential must authenticate and pass the ``execution:create`` scope check over HTTP. The
credential row carries a real keyed hash (``credential_mac`` with this module's pepper), is
written at the M4 revision by the table owner, and the database is then upgraded to head by
Alembic in a child process, as a deploy does. A ``purchase:read``-only credential written
beside it is not backfilled and is still refused on issue.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import psycopg
import pytest

from agentpay.domain.secret import Secret
from agentpay.identity.credentials import credential_mac, format_agent_credential
from tests.integration.conftest import PostgresInstance
from tests.integration.m5_qa_support import (
    GRANT_KEYS,
    PEPPER,
    PEPPER_ID,
    PURCHASES,
    TOKEN_PATTERN,
    FakeClock,
    _Uvicorn,
    human_token,
    jwt_key_file,
    m5_settings,
    policy_document,
    problem,
)
from tests.integration.test_admin_endpoints_http import seed_human
from tests.integration.test_m3_schema import _ok
from tests.integration.test_m4_migration import _insert, _seed

__all__ = ["jwt_key_file"]  # fixture, re-exported for this module

pytestmark = pytest.mark.integration

M4_REVISION = "69a91957fb9a"
ALL_SCOPES = ["execution:create", "execution:read", "purchase:create", "purchase:read"]


def _seed_credential(
    conn: psycopg.Connection, tenant_id: uuid.UUID, agent_id: uuid.UUID, scopes: list[str]
) -> str:
    """A credential with a verifiable hash; returns the raw ``agp_`` credential."""
    credential_id = uuid.uuid4()
    secret = Secret(secrets.token_urlsafe(32))
    issued = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=1)
    _insert(
        conn,
        "agent_credentials",
        {
            "id": credential_id,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "credential_hash": credential_mac(
                Secret(PEPPER.encode("utf-8")), credential_id, secret
            ),
            "hash_key_id": PEPPER_ID,
            "scopes": scopes,
            "replaces_credential_id": None,
            "created_at": issued,
            "expires_at": issued + timedelta(days=90),
            "revoked_at": None,
            "revocation_reason": None,
            "last_used_at": None,
        },
    )
    raw = format_agent_credential(credential_id, secret).reveal()
    assert isinstance(raw, str)
    return raw


def _scopes(postgres: PostgresInstance, db: str, credential: str) -> tuple[list[str], bytes]:
    credential_id = uuid.UUID(credential[4:40])
    with postgres.connect_migrator(db) as conn:
        row = conn.execute(
            "SELECT scopes, credential_hash FROM agentpay.agent_credentials WHERE id = %s",
            (credential_id,),
        ).fetchone()
    assert row is not None
    return list(row[0]), bytes(row[1])


def test_a_credential_issued_before_the_m5_upgrade_issues_a_grant_after_it(
    postgres: PostgresInstance, fresh_database: str, jwt_key_file: Path
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as conn, conn.transaction():
        seed = _seed(conn, at_m4=True)
        full = _seed_credential(
            conn, seed.tenant_id, seed.agent_id, ["purchase:create", "purchase:read"]
        )
        # One current credential per agent (agent_credentials_one_current_per_agent): the
        # read-only credential belongs to a second agent of the tenant. The scope check (R16)
        # runs before the request lookup, so it is refused 403, not 404.
        reader = uuid.uuid4()
        _insert(conn, "agents", {"id": reader, "tenant_id": seed.tenant_id,
                                 "name": f"agent-{reader.hex[:12]}", "status": "ACTIVE",
                                 "created_at": datetime.now(UTC) - timedelta(days=1),
                                 "updated_at": datetime.now(UTC) - timedelta(days=1),
                                 "revoked_at": None})  # fmt: skip
        read_only = _seed_credential(conn, seed.tenant_id, reader, ["purchase:read"])
    full_before = _scopes(postgres, db, full)
    read_only_before = _scopes(postgres, db, read_only)

    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")

    full_after = _scopes(postgres, db, full)
    assert full_after == (ALL_SCOPES, full_before[1])  # scopes widened, hash untouched
    assert _scopes(postgres, db, read_only) == read_only_before

    from apps.api.main import build_app

    settings = m5_settings(postgres, jwt_key_file, {"postgres_db": db})
    with (
        _Uvicorn(build_app(settings)) as port,
        httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=60) as client,
    ):
        # The seeded M4 policy version carries a placeholder content hash, which the purchase
        # path rightly refuses; a tenant admin publishes a real version 2 through the API.
        with postgres.connect_app(db) as app:
            _, admin = seed_human(app, tenant_id=seed.tenant_id, tenant_admin=True)
        published = client.put(
            f"/v1/agents/{seed.agent_id}/policies",
            json=policy_document(["acme"]) | {"base_version": 1},
            headers={"Authorization": f"Bearer {human_token(FakeClock(), admin)}"},
        )
        assert published.status_code == 201, published.text

        created = client.post(
            PURCHASES,
            json={
                "merchant_id": "acme",
                "amount_minor": 10_000,
                "currency": "INR",
                "purpose": "QA F-96 backfilled credential",
            },
            headers={
                "Authorization": f"Bearer {full}",
                "Idempotency-Key": f"p-{uuid.uuid4().hex}",
            },
        )
        assert created.status_code == 201, created.text
        request: dict[str, Any] = created.json()
        assert request["status"] == "APPROVED", request

        refused = client.post(
            f"{PURCHASES}/{request['request_id']}/authorization",
            headers={"Authorization": f"Bearer {read_only}"},
        )
        body = problem(refused, 403, "insufficient_scope")
        assert "execution:create" in body.get("required_scopes", []), body

        issued = client.post(
            f"{PURCHASES}/{request['request_id']}/authorization",
            headers={"Authorization": f"Bearer {full}"},
        )
        assert issued.status_code == 201, issued.text
        grant: dict[str, Any] = issued.json()
        assert set(grant) == GRANT_KEYS | {"grant_token"}, grant
        assert TOKEN_PATTERN.fullmatch(grant["grant_token"]), "token shape"
        assert grant["request_id"] == request["request_id"]
        assert grant["agent_id"] == str(seed.agent_id)
        assert grant["status"] == "ISSUED"

    with postgres.connect_migrator(db) as conn:
        stored = conn.execute(
            "SELECT pr.status, g.status FROM agentpay.purchase_requests pr"
            " JOIN agentpay.authorization_grants g ON g.purchase_request_id = pr.id"
            " WHERE pr.id = %s",
            (uuid.UUID(request["request_id"]),),
        ).fetchall()
    assert stored == [("AUTHORIZED", "ISSUED")]
