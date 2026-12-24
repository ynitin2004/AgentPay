"""The M5 grant and execution endpoints over HTTP against the migrated schema, as
``agentpay_app`` (task M5-05c; API_SPEC §1.4, §1.6, §17.3-§17.6, §17.8, §17.11, §17.13).

Wired as ``apps.api.main.build_app`` wires it, except that the purchase, grant and read use
cases share one settable clock (the M4 approvals harness), so deadlines are reached without
waiting; authentication keeps the system clock. Agents authenticate with real credentials from
``POST /v1/agents``; humans with ES256 JWTs. Each success is read back from PostgreSQL, and the
token is looked for in every other response, every audit row, every idempotency record and
every log line.

Reconciliation: (a) and (b) after each test that changes purchase state. M4's (c) and (d) flag
a legitimate ``AUTHORIZED`` request and an approval under a request that moved on in M5, so
they wait for M5-12's (c')/(d').
"""

import dataclasses
import json
import logging
import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.application.execute_grant import OPERATION as EXECUTE_OPERATION
from agentpay.application.execute_grant import ExecuteGrant
from agentpay.application.get_purchase_request import GetPurchaseRequest
from agentpay.application.issue_grant import IssueGrant
from agentpay.application.list_purchase_requests import ListPurchaseRequests
from agentpay.application.revoke_grant import RevokeGrant
from agentpay.domain.secret import Secret
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.reconciliation import bucket_discrepancies, decision_discrepancies
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.grant_keyring import GrantKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    grant_services,
    identity_admin_services,
    policy_services,
    purchase_services,
)
from apps.api.grant_schemas import render_execution
from apps.api.purchase_schemas import render_purchase_request

from .conftest import PostgresInstance
from .test_admin_endpoints_http import KEY, engine, seed_human, settings
from .test_approvals_api import PURCHASES, SettableClock, World
from .test_create_purchase_request import problem, purchase
from .test_request_expiry import _insert

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

TTL = 3600
GRANT_TTL = 300
GRANT_KEY_ID = "local"
GRANT_KEY = b"agentpay-local-only"
SMALL = 2_000_000
"""Under the 2,500,000 approval threshold: created ``AUTHORIZE``, so ``APPROVED`` at once."""
TOKEN = re.compile(r"^grt_[A-Za-z0-9_-]{43}$", re.ASCII)
MALFORMED_TOKEN = "grt_short"  # noqa: S105  # a malformed test value, not a secret
ALL_SCOPES = ["execution:create", "execution:read", "purchase:create", "purchase:read"]
GRANT_KEYS = [
    "grant_id", "request_id", "agent_id", "merchant_id", "amount_minor", "currency", "status",
    "expires_at", "created_at",
]  # fmt: skip
EXECUTION_KEYS = [
    "execution_id", "request_id", "grant_id", "agent_id", "merchant_id", "amount_minor",
    "currency", "status", "attempt_count", "result", "failure_code", "created_at", "updated_at",
    "completed_at",
]  # fmt: skip


async def _reachable() -> None:
    return None


def build_grants_app(settings: Settings, engine: sa.Engine, clock: SettableClock) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    grant_keyring = GrantKeyring(GRANT_KEY_ID, Secret(GRANT_KEY), {})
    metrics = authentication_metrics()
    ids = UuidV7Generator()
    purchases = dataclasses.replace(
        purchase_services(
            uow, metrics.rejection_record_failures, metrics.security_events,
            reservation_ttl_seconds=TTL,
        ),
        create_purchase_request=CreatePurchaseRequest(
            uow, clock, ids, render_purchase_request, reservation_ttl_seconds=TTL
        ),
        get_purchase_request=GetPurchaseRequest(uow, clock),
        list_purchase_requests=ListPurchaseRequests(uow, clock),
    )  # fmt: skip
    grants = dataclasses.replace(
        grant_services(
            uow, grant_keyring, metrics.rejection_record_failures, metrics.security_events,
            grant_ttl_seconds=GRANT_TTL,
        ),
        issue_grant=IssueGrant(
            uow, clock, ids, TokenSecretGenerator(), grant_keyring, grant_ttl_seconds=GRANT_TTL
        ),
        execute_grant=ExecuteGrant(uow, clock, ids, grant_keyring, render_execution),
        revoke_grant=RevokeGrant(uow, clock, ids),
    )  # fmt: skip
    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
            human_verifier=human_token_verifier_from_settings(settings, SystemClock()),
        ),
        identity_admin=identity_admin_services(
            uow, keyring, metrics.rejection_record_failures, metrics.security_events
        ),
        policies=policy_services(uow, metrics.rejection_record_failures, metrics.security_events),
        purchases=purchases,
        grants=grants,
    )


class GrantsWorld(World):
    """The approvals world, whose agent holds every agent scope and its own policy; the M4
    agent (``purchase:*`` only) stays as ``narrow_secret``."""

    def __init__(
        self, client: TestClient, app: psycopg.Connection, clock: SettableClock, engine: sa.Engine
    ) -> None:
        super().__init__(client, app, clock, engine)
        self.narrow_agent_id, self.narrow_secret = self.agent_id, self.secret
        self.agent_id, self.credential_id, self.secret = self.register(ALL_SCOPES)
        self.put_policy()
        self.tokens: list[str] = []

    def approved(self, amount: int = SMALL, secret: str | None = None) -> str:
        response = self.post(
            purchase(amount_minor=amount), key=f"k-{uuid.uuid4().hex}", secret=secret
        )
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        assert body["status"] == "APPROVED", body
        return str(body["request_id"])

    def issue(self, request_id: str, headers: dict[str, str] | None = None, **kw: Any) -> Any:
        response = self.client.post(
            f"{PURCHASES}/{request_id}/authorization", headers=headers or self.bearer(), **kw
        )
        if response.status_code in (200, 201):
            self.tokens.append(response.json()["grant_token"])
        return response

    def issued(self, request_id: str) -> dict[str, Any]:
        response = self.issue(request_id)
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        return body

    def execute(
        self,
        grant: dict[str, Any],
        token: str | None = None,
        key: str | None = "exec-1",
        headers: dict[str, str] | None = None,
        **overrides: Any,
    ) -> Any:
        body = {
            "grant_token": token or grant["grant_token"],
            "merchant_id": grant["merchant_id"],
            "amount_minor": grant["amount_minor"],
            "currency": grant["currency"],
            **overrides,
        }
        sent = headers or self.bearer()
        if key is not None:
            sent = {**sent, "Idempotency-Key": key}
        return self.client.post(
            f"/v1/authorizations/{grant['grant_id']}/execute", json=body, headers=sent
        )

    def revoke(self, grant_id: str, headers: dict[str, str] | None = None, **kw: Any) -> Any:
        return self.client.post(
            f"/v1/authorizations/{grant_id}/revoke", headers=headers or self.bearer(), **kw
        )

    def execution(self, execution_id: str, headers: dict[str, str] | None = None) -> Any:
        return self.client.get(f"/v1/executions/{execution_id}", headers=headers or self.bearer())

    def detail(self, request_id: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
        response = self.client.get(f"{PURCHASES}/{request_id}", headers=headers or self.bearer())
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        return body

    def grant_row(self, grant_id: str) -> dict[str, Any]:
        (row,) = self.rows(
            "SELECT * FROM agentpay.authorization_grants WHERE id = %s", uuid.UUID(grant_id)
        )
        return row

    def grant_reconciled(self) -> None:
        with self.engine.connect() as connection:
            assert bucket_discrepancies(connection, tenant_id=self.tenant_id) == []
            assert (
                decision_discrepancies(
                    connection, since=self.started - timedelta(days=1), tenant_id=self.tenant_id
                )
                == []
            )

    def assert_tokens_only_in_issue_responses(self, *others: Any) -> None:
        """No token issued in this test is in an audit row, an idempotency record, a grant row
        or any other response."""
        assert self.tokens
        stored = [
            json.dumps(row, default=str)
            for row in self.rows(
                "SELECT action, metadata FROM agentpay.audit_events WHERE tenant_id = %s",
                self.tenant_id,
            )
        ]
        stored += [
            bytes(row["response_body"]).decode("utf-8", "replace")
            for row in self.rows(
                "SELECT response_body FROM agentpay.idempotency_records"
                " WHERE tenant_id = %s AND response_body IS NOT NULL",
                self.tenant_id,
            )
        ]
        stored += [
            bytes(row["grant_hash"]).hex() + str(row)
            for row in self.rows(
                "SELECT * FROM agentpay.authorization_grants WHERE tenant_id = %s",
                self.tenant_id,
            )
        ]
        texts = stored + [response.text for response in others]
        for token in self.tokens:
            for secret in (token, token[4:]):
                assert all(secret not in text for text in texts)


@pytest.fixture
def world(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[GrantsWorld]:
    clock = SettableClock(datetime.now(UTC) + timedelta(minutes=5))
    app_under_test = build_grants_app(settings, engine, clock)
    with TestClient(app_under_test, raise_server_exceptions=False) as client:
        yield GrantsWorld(client, app, clock, engine)


# ---- the success path, end to end ------------------------------------------------------------


def test_issue_reissue_execute_and_read_have_the_documented_shapes(
    world: GrantsWorld, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    request_id = world.approved()

    first = world.issue(request_id)
    assert first.status_code == 201, first.text
    assert first.headers["cache-control"] == "no-store"
    assert "location" not in first.headers
    grant = first.json()
    assert list(grant) == [*GRANT_KEYS, "grant_token"]
    assert TOKEN.fullmatch(grant["grant_token"])
    assert grant["status"] == "ISSUED"
    assert (grant["request_id"], grant["agent_id"]) == (request_id, world.agent_id)
    assert (grant["merchant_id"], grant["amount_minor"], grant["currency"]) == (
        "merchant-flipkart-demo",
        SMALL,
        "INR",
    )
    issued_at = world.clock.current
    assert grant["expires_at"] == (issued_at + timedelta(seconds=GRANT_TTL)).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )
    shown = world.detail(request_id)
    assert shown["status"] == "AUTHORIZED"
    assert shown["grant"] == {
        "grant_id": grant["grant_id"],
        "status": "ISSUED",
        "expires_at": grant["expires_at"],
    }
    assert shown["execution"] is None

    # Re-issue after a "lost" response: same grant, new token; the old one stops working.
    world.clock.advance(seconds=10)
    second = world.issue(request_id)
    assert second.status_code == 200, second.text
    assert second.headers["cache-control"] == "no-store"
    reissued = second.json()
    assert reissued["grant_token"] != grant["grant_token"]
    assert {k: v for k, v in reissued.items() if k != "grant_token"} == {
        k: v for k, v in grant.items() if k != "grant_token"
    }
    stale = world.execute(grant, key="exec-stale")
    problem(stale, 403, "invalid_grant")

    claimed = world.execute(reissued)
    assert claimed.status_code == 202, claimed.text
    execution = claimed.json()
    assert list(execution) == EXECUTION_KEYS
    assert claimed.headers["location"] == f"/v1/executions/{execution['execution_id']}"
    assert (execution["status"], execution["attempt_count"]) == ("PENDING", 0)
    assert (execution["result"], execution["failure_code"], execution["completed_at"]) == (
        None,
        None,
        None,
    )
    assert (execution["grant_id"], execution["request_id"]) == (grant["grant_id"], request_id)
    replay = world.execute(reissued)
    assert replay.status_code == 202
    assert replay.content == claimed.content
    assert replay.headers["idempotency-replayed"] == "true"
    assert replay.headers["location"] == claimed.headers["location"]

    read = world.execution(execution["execution_id"])
    assert read.status_code == 200, read.text
    assert read.json() == execution
    for human in (world.admin, world.approver):
        assert world.execution(execution["execution_id"], world.human(human)).json() == execution
    shown = world.detail(request_id)
    assert shown["status"] == "EXECUTING"
    assert shown["grant"]["status"] == "CLAIMED"
    assert shown["execution"] == {"execution_id": execution["execution_id"], "status": "PENDING"}
    assert world.detail(request_id, world.human(world.admin)) == shown
    listed = world.client.get(PURCHASES, headers=world.bearer())
    assert [item for item in listed.json()["data"] if item["request_id"] == request_id] == [shown]

    world.assert_tokens_only_in_issue_responses(stale, claimed, replay, read, listed)
    for record in caplog.records:
        text = record.getMessage() + json.dumps(record.__dict__, default=str)
        assert all(token not in text and token[4:] not in text for token in world.tokens)
    world.grant_reconciled()


def test_revoke_by_the_agent_and_by_a_human(world: GrantsWorld) -> None:
    mine = world.issued(world.approved())
    revoked = world.revoke(mine["grant_id"])
    assert revoked.status_code == 200, revoked.text
    body = revoked.json()
    assert list(body) == GRANT_KEYS
    assert body["status"] == "REVOKED"
    again = world.revoke(mine["grant_id"])
    assert again.status_code == 200 and again.json() == body
    assert world.detail(mine["request_id"])["status"] == "CANCELLED"
    assert world.hold(mine["request_id"])["status"] == "RELEASED"
    problem(world.execute(mine), 409, "grant_not_usable")

    theirs = world.issued(world.approved())
    by_approver = world.revoke(theirs["grant_id"], world.human(world.approver))
    assert by_approver.status_code == 200, by_approver.text
    assert by_approver.json()["status"] == "REVOKED"
    revokers = world.rows(
        "SELECT actor_type, metadata->>'grant_id' AS grant_id FROM agentpay.audit_events"
        " WHERE tenant_id = %s AND action = 'grant.revoked' ORDER BY created_at",
        world.tenant_id,
    )
    assert [(r["actor_type"], r["grant_id"]) for r in revokers] == [
        ("agent", mine["grant_id"]),
        ("human", theirs["grant_id"]),
    ]
    world.assert_tokens_only_in_issue_responses(revoked, again, by_approver)
    world.grant_reconciled()


# ---- who may call ----------------------------------------------------------------------------


def test_humans_cannot_issue_or_execute(world: GrantsWorld) -> None:
    grant = world.issued(world.approved())
    for subject in (world.admin, world.approver):
        body = problem(
            world.issue(grant["request_id"], world.human(subject)),
            403,
            "principal_type_not_allowed",
        )
        assert body["allowed_principal_types"] == ["agent"]
        problem(
            world.execute(grant, headers=world.human(subject)), 403, "principal_type_not_allowed"
        )
    assert world.grant_row(grant["grant_id"])["status"] == "ISSUED"


def test_missing_scopes_are_403_with_required_scopes(world: GrantsWorld) -> None:
    grant = world.issued(world.approved())
    claimed = world.execute(grant).json()
    narrow = world.bearer(world.narrow_secret)
    request_id = world.approved(secret=world.narrow_secret)

    for response, scope in (
        (world.issue(request_id, narrow), "execution:create"),
        (world.execute(grant, headers=narrow, key="exec-narrow"), "execution:create"),
        (world.revoke(grant["grant_id"], narrow), "execution:create"),
        (world.execution(claimed["execution_id"], narrow), "execution:read"),
    ):
        assert problem(response, 403, "insufficient_scope")["required_scopes"] == [scope]


def test_another_agents_or_an_unknown_resource_is_404_and_recorded(world: GrantsWorld) -> None:
    grant = world.issued(world.approved())
    claimed = world.execute(grant).json()
    # Another agent of the same tenant, with every scope.
    _, _, other_secret = world.register(ALL_SCOPES)
    stranger = world.bearer(other_secret)
    unknown_grant = uuid.uuid4()
    unknown_execution = uuid.uuid4()

    for response in (
        world.issue(grant["request_id"], stranger),
        world.issue(str(uuid.uuid4())),
        world.issue("not-a-uuid"),
        world.execute(grant, headers=stranger, key="exec-other"),
        world.revoke(grant["grant_id"], stranger),
        world.revoke("not-a-uuid"),
        world.revoke(str(unknown_grant)),
        world.execution(claimed["execution_id"], stranger),
        world.execution(str(unknown_execution)),
    ):
        problem(response, 404, "not_found")
    records = world.rows(
        "SELECT resource_type, resource_id, metadata FROM agentpay.audit_events"
        " WHERE tenant_id = %s AND action = 'resource.not_found' ORDER BY created_at, id",
        world.tenant_id,
    )
    assert len(records) == 9
    assert [r["resource_type"] for r in records[:3]] == [
        "purchase_request",
        "purchase_request",
        None,
    ]
    # ADR-137: a grant or execution path names its own resource; a non-UUID is never stored.
    assert [(r["resource_type"], r["resource_id"]) for r in records[3:]] == [
        ("authorization_grant", uuid.UUID(grant["grant_id"])),
        ("authorization_grant", uuid.UUID(grant["grant_id"])),
        (None, None),
        ("authorization_grant", unknown_grant),
        ("execution_attempt", uuid.UUID(claimed["execution_id"])),
        ("execution_attempt", unknown_execution),
    ]
    assert [r["metadata"]["requested_id_valid"] for r in records[3:]] == [
        True,
        True,
        False,
        True,
        True,
        True,
    ]
    assert world.grant_row(grant["grant_id"])["status"] == "CLAIMED"


# ---- each documented refusal -----------------------------------------------------------------


def test_issue_refusals(world: GrantsWorld) -> None:
    pending = world.pending()["request_id"]
    body = problem(world.issue(pending), 409, "purchase_request_not_approved")
    assert body["request_status"] == "PENDING_APPROVAL"

    grant = world.issued(world.approved())
    assert world.execute(grant).status_code == 202
    # Once claimed, the request is EXECUTING: §17.3 step (4) "any other status" applies.
    body = problem(world.issue(grant["request_id"]), 409, "purchase_request_not_approved")
    assert body["request_status"] == "EXECUTING"

    request_id = world.approved()
    problem(
        world.issue(request_id, {**world.bearer(), "Idempotency-Key": "k"}),
        400,
        "idempotency_not_supported",
    )
    problem(world.issue(request_id, json={}), 422, "validation_error")
    problem(world.issue(request_id, json={"amount_minor": 1}), 422, "validation_error")
    problem(world.issue(request_id, json={"grant_token": "x"}), 422, "forbidden_field")
    text = {**world.bearer(), "Content-Type": "text/plain"}
    problem(world.issue(request_id, text, content=b"x"), 415, "unsupported_media_type")
    large = {**world.bearer(), "Content-Type": "application/json"}
    problem(world.issue(request_id, large, content=b"x" * 70_000), 413, "payload_too_large")
    assert world.request_row(request_id)["status"] == "APPROVED"
    world.grant_reconciled()


def test_issue_past_the_request_deadline_expires_it(world: GrantsWorld) -> None:
    request_id = world.approved()
    world.clock.advance(seconds=TTL)

    body = problem(world.issue(request_id), 409, "purchase_request_not_approved")

    assert body["request_status"] == "EXPIRED"
    assert world.hold(request_id)["status"] == "EXPIRED"
    world.grant_reconciled()


def _policy(base_version: int, *, maximum: int = 8_000_000, threshold: int = 2_500_000) -> Any:
    return {
        "limits": [
            {
                "currency": "INR",
                "per_transaction_max_minor": maximum,
                "daily_limit_minor": 15_000_000,
                "approval_threshold_minor": threshold,
            }
        ],
        "allowed_merchants": ["merchant-flipkart-demo", "merchant-amazon-demo"],
        "base_version": base_version,
    }


def test_reevaluation_outcomes_at_issue_and_execute(world: GrantsWorld) -> None:
    to_deny = world.approved()
    to_cancel = world.approved()
    claim_denied = world.issued(world.approved())
    response = world.client.put(
        f"/v1/agents/{world.agent_id}/policies",
        json=_policy(1, threshold=1_000_000),
        headers=world.human(world.admin),
    )
    assert response.status_code == 201, response.text

    body = problem(world.issue(to_cancel), 409, "approval_required")
    assert body["request_status"] == "CANCELLED"
    body = problem(world.execute(claim_denied), 409, "approval_required")
    assert body["request_status"] == "CANCELLED"
    assert world.grant_row(claim_denied["grant_id"])["status"] == "REVOKED"

    response = world.client.put(
        f"/v1/agents/{world.agent_id}/policies",
        json=_policy(2, maximum=1_000_000, threshold=500_000),
        headers=world.human(world.admin),
    )
    assert response.status_code == 201, response.text
    body = problem(world.issue(to_deny), 409, "purchase_request_revalidation_denied")
    assert body["request_status"] == "DENIED"
    assert "AMOUNT_EXCEEDS_TRANSACTION_MAX" in body["reason_codes"]
    for request_id in (to_deny, to_cancel, claim_denied["request_id"]):
        assert world.hold(request_id)["status"] == "RELEASED"
    world.grant_reconciled()


def test_execute_refusals(world: GrantsWorld, postgres: PostgresInstance) -> None:
    grant = world.issued(world.approved())

    problem(world.execute(grant, key=None), 400, "idempotency_key_required")
    problem(world.execute(grant, key="has space"), 400, "invalid_idempotency_key")
    problem(world.execute(grant, execution_id=str(uuid.uuid4())), 422, "forbidden_field")
    problem(world.execute(grant, amount_minor=str(SMALL)), 422, "validation_error")
    body = problem(world.execute(grant, token=MALFORMED_TOKEN), 422, "validation_error")
    assert body["errors"][0]["location"] == ["body", "grant_token"]
    wrong = "grt_" + "A" * 43
    problem(world.execute(grant, token=wrong, key="exec-wrong"), 403, "invalid_grant")
    mismatch = world.execute(grant, key="exec-mismatch", amount_minor=SMALL - 1)
    body = problem(mismatch, 409, "grant_binding_mismatch")
    assert str(SMALL - 1) not in mismatch.text
    rejected = world.rows(
        "SELECT metadata FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'grant.rejected' ORDER BY created_at, id",
        world.tenant_id,
    )
    assert [r["metadata"]["reason"] for r in rejected] == ["token_mismatch", "binding_mismatch"]

    # A claim of the same key not yet committed by another session.
    now = world.clock.current
    with postgres.connect_app() as holder:
        holder.autocommit = False
        _insert(holder, "idempotency_records", {
            "id": uuid.uuid4(), "tenant_id": world.tenant_id,
            "agent_id": uuid.UUID(world.agent_id), "human_principal_id": None,
            "operation": EXECUTE_OPERATION, "idempotency_key": "exec-held",
            "request_hash": b"\x01" * 32, "resource_id": uuid.UUID(grant["request_id"]),
            "created_at": now, "expires_at": now + timedelta(hours=24)})  # fmt: skip
        response = world.execute(grant, key="exec-held")
        holder.rollback()
    problem(response, 409, "idempotency_in_progress")
    assert response.headers["retry-after"] == "1"

    # The purchase row held by another transaction.
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.purchase_requests WHERE id = %s FOR UPDATE",
            (uuid.UUID(grant["request_id"]),),
        )
        response = world.execute(grant, key="exec-busy")
        holder.rollback()
    problem(response, 503, "purchase_request_busy")
    assert response.headers["retry-after"] == "1"
    assert world.grant_row(grant["grant_id"])["status"] == "ISSUED"

    assert world.execute(grant).status_code == 202
    problem(world.execute(grant, key="exec-1", currency="usd"), 409, "idempotency_key_conflict")
    body = problem(world.execute(grant, key="exec-2"), 409, "grant_not_usable")
    assert body["grant_status"] == "CLAIMED"
    body = problem(world.revoke(grant["grant_id"]), 409, "grant_not_revocable")
    assert (body["grant_status"], body["request_status"]) == ("CLAIMED", "EXECUTING")
    world.assert_tokens_only_in_issue_responses()
    world.grant_reconciled()


def test_revoke_and_read_refusals(world: GrantsWorld) -> None:
    grant = world.issued(world.approved())
    problem(
        world.revoke(grant["grant_id"], {**world.bearer(), "Idempotency-Key": "k"}),
        400,
        "idempotency_not_supported",
    )
    problem(world.revoke(grant["grant_id"], json={}), 422, "validation_error")
    claimed = world.execute(grant).json()
    problem(
        world.client.get(
            f"/v1/executions/{claimed['execution_id']}?limit=1", headers=world.bearer()
        ),
        422,
        "validation_error",
    )

    # Late revoke (ADR-134): past the request deadline the expiry is applied and committed.
    late = world.issued(world.approved())
    world.clock.advance(seconds=TTL)
    body = problem(world.revoke(late["grant_id"]), 409, "grant_not_revocable")
    assert (body["grant_status"], body["request_status"]) == ("EXPIRED", "EXPIRED")
    assert world.hold(late["request_id"])["status"] == "EXPIRED"
    world.grant_reconciled()


def test_a_revoked_credential_is_401(world: GrantsWorld) -> None:
    request_id = world.approved()
    response = world.client.post(
        f"/v1/agents/{world.agent_id}/revoke", headers=world.human(world.admin)
    )
    assert response.status_code == 200, response.text

    problem(world.issue(request_id), 401, "credential_revoked")
    assert world.request_row(request_id)["status"] == "APPROVED"


def test_openapi_documents_the_grant_routes(world: GrantsWorld) -> None:
    paths = world.client.get("/openapi.json").json()["paths"]
    issue = paths[f"{PURCHASES}/{{request_id}}/authorization"]["post"]["responses"]
    execute = paths["/v1/authorizations/{grant_id}/execute"]["post"]["responses"]
    revoke = paths["/v1/authorizations/{grant_id}/revoke"]["post"]["responses"]
    read = paths["/v1/executions/{execution_id}"]["get"]["responses"]
    assert {"200", "201", "400", "401", "403", "404", "409", "413", "415", "422", "503"} <= set(
        issue
    )
    assert {"202", "400", "401", "403", "404", "409", "413", "415", "422", "503"} <= set(execute)
    assert {"200", "400", "401", "403", "404", "409", "422", "503"} <= set(revoke)
    assert {"200", "401", "403", "404", "422", "503"} <= set(read)


def test_seeded_humans_without_a_role_cannot_read_or_revoke(world: GrantsWorld) -> None:
    grant = world.issued(world.approved())
    # A membership always carries a role (tenant_memberships_has_role), so a role-less human is
    # a principal with no membership at all.
    _, nobody = seed_human(world.app)
    claimed = world.execute(grant).json()
    for response in (
        world.revoke(grant["grant_id"], world.human(nobody)),
        world.execution(claimed["execution_id"], world.human(nobody)),
    ):
        assert problem(response, 403, "insufficient_role")["required_role"] == "approver"
