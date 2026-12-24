"""QA M5-09 (pass A): grant safety over HTTP, written from the contract before the code
(API_SPEC §17.1-§17.8, §17.11, §17.13, §17.14; DATA_MODEL §19.6, §19.9; ADR-113-ADR-118,
ADR-123, ADR-124, ADR-134; FAILURE_MATRIX F-11, F-12, F-17, F-18, F-81, F-88, F-95; plan §9
T-16-T-18).

Real PostgreSQL, the production API builder on a loopback port, agent credentials issued by
``POST /v1/agents``, ES256 human JWTs, one settable clock (``m5_qa_support``). No worker and no
simulator: pass A runs before M5-06, so every execution here stays ``PENDING``.

Each refusal is checked for its documented status, code and extensions, for "nothing changed"
in PostgreSQL (grant, request, hold, bucket, executions, idempotency records), and for the
audit row the contract names. Each success is read back from PostgreSQL. Reconciliation (a),
(b), (c'), (d'), (e) runs after every test that changes state.

Mutation targets (run at pass A, not now): ``test_the_claim_refuses_a_grant_at_its_expiry_instant``
breaks if the claim's ``expires_at > :now`` becomes ``>=`` or is dropped; the race suites
(``tests/concurrency/test_issue_races.py``, ``test_grant_expiry_races.py``) break if the
``status = 'ISSUED'`` guard is dropped.
"""

from __future__ import annotations

import hashlib
import http.client
import logging
import secrets
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx2 as httpx
import psycopg
import pytest
import sqlalchemy as sa

from tests.integration.conftest import _isolated_from_local_configuration, app, postgres
from tests.integration.m5_qa_support import (
    AMOUNT,
    EXECUTION_KEYS,
    GRANT_KEY_ID,
    GRANT_KEYS,
    GRANT_TTL,
    PRE_M5_SCOPES,
    PURCHASES,
    TOKEN_PATTERN,
    ApiServer,
    Grant,
    World,
    api_server,
    as_utc,
    assert_absent,
    fake_clock,
    jwt_key_file,
    problem,
    run_janitor,
    world,
)

__all__ = [
    "_isolated_from_local_configuration",
    "api_server",
    "app",
    "fake_clock",
    "jwt_key_file",
    "postgres",
    "world",
]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration


def _key() -> str:
    return f"exec-{uuid.uuid4().hex}"


def _random_token() -> str:
    return "grt_" + secrets.token_urlsafe(32)  # 32 bytes: exactly 43 base64url characters


def _grant_state(world: World, grant: Grant) -> tuple[Any, ...]:
    """Everything a refused grant call must leave untouched."""
    return (
        world.grant_row(grant.request_id),
        world.request_row(grant.request_id)["status"],
        world.hold(grant.request_id)["status"],
        world.bucket(grant.agent),
        world.executions(grant.request_id),
        world.rows(
            "SELECT id FROM agentpay.idempotency_records WHERE tenant_id = %s"
            " AND operation = 'execution.create' ORDER BY id",
            world.tenant_id,
        ),
    )


def _reserved(world: World, agent: Any = None) -> int:
    return sum(int(b["reserved_minor"]) for b in world.bucket(agent))


# ---- issue: shown once, hash only, binding from the stored request ---------------------------


def test_issue_returns_the_token_once_with_no_store_and_stores_only_a_keyed_hash(
    world: World,
) -> None:
    request = world.purchase()
    response = world.issue(request["request_id"])

    assert response.status_code == 201, response.text
    assert "no-store" in response.headers.get("cache-control", "")
    assert "location" not in response.headers
    body = response.json()
    assert set(body) == GRANT_KEYS | {"grant_token"}
    assert TOKEN_PATTERN.fullmatch(body["grant_token"])
    assert body["status"] == "ISSUED"
    assert (body["request_id"], body["agent_id"]) == (request["request_id"], world.agent.agent_id)
    assert (body["merchant_id"], body["amount_minor"], body["currency"]) == (
        request["merchant_id"],
        request["amount_minor"],
        request["currency"],
    )
    # ADR-114: min(issued_at + TTL, request deadline); here the TTL is the shorter one.
    issued = as_utc(body["created_at"])
    assert as_utc(body["expires_at"]) == min(
        issued + timedelta(seconds=GRANT_TTL), as_utc(request["expires_at"])
    )

    row = world.grant_row(request["request_id"])
    assert row is not None
    assert str(row["id"]) == body["grant_id"]
    assert row["status"] == "ISSUED"
    assert len(bytes(row["grant_hash"])) == 32
    assert row["hash_key_id"] == GRANT_KEY_ID
    assert row["expires_at"] == as_utc(body["expires_at"])
    assert world.request_row(request["request_id"])["status"] == "AUTHORIZED"
    assert world.hold(request["request_id"])["status"] == "HELD"
    issued_audit = world.audit("grant.issued", request["request_id"])
    assert len(issued_audit) == 1
    assert issued_audit[0]["actor_type"] == "agent"
    assert issued_audit[0]["metadata"]["grant_id"] == body["grant_id"]
    assert_absent(world.all_text(), body["grant_token"], "the database")
    world.reconciled()


def test_the_token_is_never_returned_again(world: World) -> None:
    grant = world.grant()
    other = world.grant()
    seen: list[httpx.Response] = []

    seen.append(world.get_purchase(grant.request_id, grant.agent.headers))
    seen.append(world.get_purchase(grant.request_id, world.human(world.approver)))
    seen.append(world.client.get(PURCHASES, headers=grant.agent.headers))
    seen.append(world.client.get(PURCHASES, headers=world.human(world.admin)))
    executed = world.execute(grant, key="k-never-again")
    seen.append(executed)
    seen.append(world.execute(grant, key="k-never-again"))
    execution_id = executed.json()["execution_id"]
    seen.append(world.get_execution(execution_id, grant.agent.headers))
    seen.append(world.get_execution(execution_id, world.human(world.approver)))
    seen.append(world.get_purchase(grant.request_id, grant.agent.headers))
    seen.append(world.revoke(other.grant_id, other.agent.headers))
    seen.append(world.revoke(other.grant_id, other.agent.headers))
    seen.append(world.get_purchase(other.request_id, other.agent.headers))

    for response in seen:
        assert response.status_code < 300, response.text
        assert "grant_token" not in response.text
        for token in (grant.token, other.token):
            assert_absent(response.text, token, f"{response.request.method} {response.request.url}")
    summary = seen[0].json()
    assert set(summary["grant"]) == {"grant_id", "status", "expires_at"}
    assert summary["grant"]["grant_id"] == grant.grant_id
    assert summary["execution"] is None
    after = seen[8].json()
    assert after["grant"]["status"] == "CLAIMED"
    assert after["execution"] == {"execution_id": execution_id, "status": "PENDING"}
    assert set(seen[9].json()) == GRANT_KEYS  # revoke: the representation without the token
    for token in (grant.token, other.token):
        assert_absent(world.all_text(), token, "the database")
    world.reconciled()


def test_the_token_is_never_logged(world: World, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    grant = world.grant()
    reissued = world.issue(grant.request_id)
    assert reissued.status_code == 200, reissued.text
    new_token = reissued.json()["grant_token"]
    problem(world.execute(grant, key=_key()), 403, "invalid_grant")  # the dead token
    problem(world.execute(grant, key=_key(), token=new_token, amount_minor=AMOUNT + 1), 409,
            "grant_binding_mismatch")  # fmt: skip
    malformed = new_token[:-1] + "+"
    problem(world.execute(grant, key=_key(), token=malformed), 422, "validation_error")
    key = _key()
    assert world.execute(grant, key=key, token=new_token).status_code == 202
    assert world.execute(grant, key=key, token=new_token).status_code == 202

    assert caplog.records, "the API logged nothing; the capture is not wired"
    logged = "\n".join(
        record.getMessage() + repr(record.args) + repr(record.__dict__) for record in caplog.records
    )
    for token in (grant.token, new_token, malformed):
        assert token not in logged
        assert token[4:] not in logged


# ---- re-issue (ADR-118, F-18) ------------------------------------------------------------------


def test_reissue_rekeys_the_same_grant_and_kills_the_old_token(world: World) -> None:
    grant = world.grant()
    before = world.grant_row(grant.request_id)
    assert before is not None

    response = world.issue(grant.request_id)

    assert response.status_code == 200, response.text
    assert "no-store" in response.headers.get("cache-control", "")
    body = response.json()
    assert set(body) == GRANT_KEYS | {"grant_token"}
    assert body["grant_token"] != grant.token
    for unchanged in ("grant_id", "created_at", "expires_at", "merchant_id", "amount_minor",
                      "currency", "status", "request_id", "agent_id"):  # fmt: skip
        assert body[unchanged] == grant.body[unchanged], unchanged
    after = world.grant_row(grant.request_id)
    assert after is not None
    assert bytes(after["grant_hash"]) != bytes(before["grant_hash"])
    assert (after["id"], after["status"], after["expires_at"], after["created_at"]) == (
        before["id"], "ISSUED", before["expires_at"], before["created_at"],
    )  # fmt: skip
    assert len(world.audit("grant.reissued", grant.request_id)) == 1

    # The old token is dead at commit; the refusal neither claims nor consumes the key.
    key = _key()
    state = _grant_state(world, grant)
    problem(world.execute(grant, key=key), 403, "invalid_grant")
    assert _grant_state(world, grant) == state
    rejected = world.audit("grant.rejected", grant.request_id)
    assert [r["metadata"]["reason"] for r in rejected] == ["token_mismatch"]
    assert world.execute(grant, key=key, token=body["grant_token"]).status_code == 202
    world.reconciled()


def test_reissue_is_impossible_once_claimed_revoked_or_expired(world: World) -> None:
    claimed = world.grant()
    assert world.execute(claimed, key=_key()).status_code == 202
    claimed_row = world.grant_row(claimed.request_id)
    # A claim moves the request to EXECUTING, so step 4 answers on the request, not the grant
    # (API_SPEC §17.3 step 4, DATA_MODEL §19.9.1 step 4: "any other status").
    body = problem(world.issue(claimed.request_id), 409, "purchase_request_not_approved")
    assert body["request_status"] == "EXECUTING"
    assert "grant_token" not in body
    assert world.grant_row(claimed.request_id) == claimed_row  # no re-key of a claimed grant

    revoked = world.grant()
    assert world.revoke(revoked.grant_id, revoked.agent.headers).status_code == 200
    body = problem(world.issue(revoked.request_id), 409, "purchase_request_not_approved")
    assert body["request_status"] == "CANCELLED"

    lapsed = world.grant()
    before = world.grant_row(lapsed.request_id)
    assert before is not None
    world.clock.advance_to(before["expires_at"] + timedelta(seconds=1))
    body = problem(world.issue(lapsed.request_id), 409, "grant_not_usable")
    assert body["grant_status"] == "EXPIRED"
    assert world.grant_row(lapsed.request_id) == before  # no re-key, no extension
    world.reconciled()


# ---- execute: token, binding, holder (F-81, T-16) --------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [("merchant_id", "other"), ("amount_minor", AMOUNT + 1), ("currency", "USD")],
)
def test_binding_mismatch_is_409_audited_without_echo_and_leaves_the_key_free(
    world: World, field: str, value: Any
) -> None:
    grant = world.grant()
    asserted = world.other_merchant if value == "other" else value
    key = _key()
    state = _grant_state(world, grant)

    response = world.execute(grant, key=key, **{field: asserted})

    body = problem(response, 409, "grant_binding_mismatch")
    assert "grant_status" not in body
    assert str(asserted) not in response.text
    assert _grant_state(world, grant) == state
    (rejected,) = world.audit("grant.rejected", grant.request_id)
    assert rejected["actor_type"] == "agent"
    assert rejected["metadata"]["reason"] == "binding_mismatch"
    assert rejected["metadata"]["fields"] == [field]
    assert str(asserted) not in repr(rejected["metadata"])
    assert world.execute(grant, key=key).status_code == 202
    world.reconciled()


def test_currency_case_is_normalised_not_a_mismatch(world: World) -> None:
    grant = world.grant()
    response = world.execute(grant, key=_key(), currency="inr")
    assert response.status_code == 202, response.text
    assert response.json()["currency"] == "INR"
    world.reconciled()


def test_a_wrong_token_or_another_grants_token_is_403_and_claims_nothing(world: World) -> None:
    first, second = world.grant(), world.grant()
    state = (_grant_state(world, first), _grant_state(world, second))

    # Case-flip only the secret: flipping the prefix too would make the token malformed (422).
    for token in (_random_token(), second.token, "grt_" + first.token[4:].swapcase()):
        response = world.execute(first, key=_key(), token=token)
        problem(response, 403, "invalid_grant")
        assert_absent(response.text, token, "the 403 body")

    assert (_grant_state(world, first), _grant_state(world, second)) == state
    rejected = world.audit("grant.rejected", first.request_id)
    assert [r["metadata"]["reason"] for r in rejected] == ["token_mismatch"] * 3
    assert world.audit("grant.rejected", second.request_id) == []
    # A hash is bound to its grant ID (ADR-124): each token still works only for its own grant.
    assert world.execute(second, key=_key()).status_code == 202
    assert world.execute(first, key=_key()).status_code == 202
    world.reconciled()


MALFORMED_TOKENS = [
    pytest.param(None, id="null"),
    pytest.param(12345, id="number"),
    pytest.param("", id="empty"),
    pytest.param("grt_" + "A" * 42, id="42-chars"),
    pytest.param("grt_" + "A" * 44, id="44-chars"),
    pytest.param("GRT_" + "A" * 43, id="upper-prefix"),
    pytest.param("agp_" + "A" * 43, id="credential-prefix"),
    pytest.param("grt_" + "A" * 42 + "=", id="padding"),
    pytest.param("grt_" + "A" * 42 + "+", id="non-url-alphabet"),
    pytest.param(" grt_" + "A" * 43, id="leading-space"),
    pytest.param("grt_" + "A" * 43 + "\n", id="trailing-newline"),
    pytest.param("grt_" + "A" * 42 + "\u00c5", id="non-ascii"),
]


@pytest.mark.parametrize("token", MALFORMED_TOKENS)
def test_a_malformed_token_is_422_before_anything_is_read(world: World, token: Any) -> None:
    grant = world.grant()
    state = _grant_state(world, grant)
    response = world.execute(grant, key=_key(), body={"grant_token": token, **grant.binding()})
    problem(response, 422, "validation_error")
    if isinstance(token, str) and token:
        assert token not in response.text
    assert _grant_state(world, grant) == state
    assert world.audit("grant.rejected", grant.request_id) == []


def test_a_missing_token_is_422(world: World) -> None:
    grant = world.grant()
    problem(world.execute(grant, key=_key(), body=grant.binding()), 422, "validation_error")


def _identical_404(response: httpx.Response) -> tuple[int, str, str]:
    body = problem(response, 404, "not_found")
    return response.status_code, body["code"], body["title"]


def test_another_agent_or_tenant_gets_404_even_with_the_right_token(
    world: World, api_server: ApiServer, app: psycopg.Connection
) -> None:
    grant = world.grant()
    sibling = world.new_agent()
    stranger_world = World(api_server, app)
    try:
        stranger = stranger_world.agent
        stranger_human = stranger_world.human(stranger_world.approver)
        unknown = str(uuid.uuid4())
        baseline = _identical_404(
            world.client.post(f"/v1/authorizations/{unknown}/execute",
                              json={"grant_token": grant.token, **grant.binding()},
                              headers={**sibling.headers, "Idempotency-Key": _key()})
        )  # fmt: skip
        state = _grant_state(world, grant)

        for caller in (sibling, stranger):
            assert _identical_404(world.execute(grant, key=_key(), agent=caller)) == baseline
            assert _identical_404(world.revoke(grant.grant_id, caller.headers)) == baseline
            assert _identical_404(world.issue(grant.request_id, caller)) == baseline
        assert _identical_404(world.revoke(grant.grant_id, stranger_human)) == baseline
        assert _grant_state(world, grant) == state
        assert world.audit("grant.rejected", grant.request_id) == []

        executed = world.execute(grant, key=_key())
        assert executed.status_code == 202, executed.text
        execution_id = executed.json()["execution_id"]
        for headers in (sibling.headers, stranger.headers, stranger_human):
            assert _identical_404(world.get_execution(execution_id, headers)) == baseline
            assert _identical_404(world.get_purchase(grant.request_id, headers)) == baseline
        world.reconciled(stranger_world.tenant_id)
    finally:
        stranger_world.close()


@pytest.mark.parametrize("role", ["approver", "admin"])
def test_human_principals_cannot_issue_or_execute(world: World, role: str) -> None:
    human = world.human(getattr(world, role))
    request = world.purchase()
    problem(world.client.post(f"{PURCHASES}/{request['request_id']}/authorization",
                              headers=human), 403, "principal_type_not_allowed")  # fmt: skip
    assert world.grant_row(request["request_id"]) is None
    grant = world.grant()
    state = _grant_state(world, grant)
    response = world.client.post(
        f"/v1/authorizations/{grant.grant_id}/execute",
        json={"grant_token": grant.token, **grant.binding()},
        headers={**human, "Idempotency-Key": _key()},
    )
    problem(response, 403, "principal_type_not_allowed")
    assert _grant_state(world, grant) == state


@pytest.mark.parametrize("role", ["approver", "admin"])
def test_a_human_of_the_tenant_may_revoke(world: World, role: str) -> None:
    grant = world.grant()
    reserved = _reserved(world)

    response = world.revoke(grant.grant_id, world.human(getattr(world, role)))

    assert response.status_code == 200, response.text
    assert set(response.json()) == GRANT_KEYS
    assert response.json()["status"] == "REVOKED"
    assert world.request_row(grant.request_id)["status"] == "CANCELLED"
    assert world.hold(grant.request_id)["status"] == "RELEASED"
    assert _reserved(world) == reserved - AMOUNT
    (revoked,) = world.audit("grant.revoked", grant.request_id)
    assert revoked["actor_type"] == "human"
    world.reconciled()


def test_missing_scopes_are_403_insufficient_scope(world: World) -> None:
    grant = world.grant()
    no_create = world.new_agent(["purchase:create", "purchase:read", "execution:read"])
    no_read = world.new_agent(["purchase:create", "purchase:read", "execution:create"])
    pre_m5 = world.new_agent(PRE_M5_SCOPES)

    request = world.purchase(no_create)
    body = problem(world.issue(request["request_id"], no_create), 403, "insufficient_scope")
    assert body["required_scopes"] == ["execution:create"]
    request = world.purchase(pre_m5)
    problem(world.issue(request["request_id"], pre_m5), 403, "insufficient_scope")
    # The scope is checked before the grant is looked up (R16 before R17).
    body = problem(world.execute(grant, key=_key(), agent=no_create), 403, "insufficient_scope")
    assert body["required_scopes"] == ["execution:create"]
    problem(world.revoke(grant.grant_id, no_create.headers), 403, "insufficient_scope")

    executed = world.execute(grant, key=_key())
    assert executed.status_code == 202, executed.text
    body = problem(
        world.get_execution(executed.json()["execution_id"], no_read.headers),
        403,
        "insufficient_scope",
    )
    assert body["required_scopes"] == ["execution:read"]


# ---- what a caller can never set (§17.14) -----------------------------------------------------


@pytest.mark.parametrize(
    ("member", "code"),
    [
        ("tenant_id", "forbidden_field"),
        ("agent_id", "forbidden_field"),
        ("grant_token", "forbidden_field"),
        ("expires_at", "forbidden_field"),
        # Not in the §1.4 server-owned set, so §17.14's rule gives validation_error (§17.3
        # wording corrected 2026-12-24).
        ("amount_minor", "validation_error"),
        ("merchant_id", "validation_error"),
        ("status", "forbidden_field"),
        ("ttl_seconds", "validation_error"),
    ],
)
def test_issue_takes_no_body(world: World, member: str, code: str) -> None:
    request = world.purchase()
    response = world.issue(request["request_id"], json={member: str(uuid.uuid4())})
    problem(response, 422, code)
    assert world.grant_row(request["request_id"]) is None
    assert world.request_row(request["request_id"])["status"] == "APPROVED"


@pytest.mark.parametrize(
    ("member", "code"),
    [
        ("tenant_id", "forbidden_field"),
        ("agent_id", "forbidden_field"),
        ("request_id", "forbidden_field"),
        ("grant_id", "forbidden_field"),
        ("execution_id", "forbidden_field"),
        ("status", "forbidden_field"),
        ("attempt_count", "forbidden_field"),
        ("result", "forbidden_field"),
        ("failure_code", "forbidden_field"),
        ("expires_at", "forbidden_field"),
        ("simulator_reference", "forbidden_field"),
        ("note", "validation_error"),
    ],
)
def test_execute_refuses_every_member_but_the_four(world: World, member: str, code: str) -> None:
    grant = world.grant()
    state = _grant_state(world, grant)
    body = {"grant_token": grant.token, **grant.binding(), member: str(uuid.uuid4())}
    problem(world.execute(grant, key=_key(), body=body), 422, code)
    assert _grant_state(world, grant) == state


def test_identity_headers_are_ignored(world: World, api_server: ApiServer,
                                      app: psycopg.Connection) -> None:  # fmt: skip
    other = World(api_server, app)
    try:
        grant = world.grant()
        forged = {"X-Tenant-ID": str(other.tenant_id), "X-Agent-ID": other.agent.agent_id}
        response = world.execute(grant, key=_key(), headers=forged)
        assert response.status_code == 202, response.text
        assert response.json()["agent_id"] == world.agent.agent_id
        row = world.execution_row(response.json()["execution_id"])
        assert row["tenant_id"] == world.tenant_id
        world.reconciled(other.tenant_id)
    finally:
        other.close()


def test_idempotency_key_rules_per_route(world: World) -> None:
    request = world.purchase()
    problem(world.issue(request["request_id"], headers={"Idempotency-Key": "k-1"}), 400,
            "idempotency_not_supported")  # fmt: skip
    assert world.grant_row(request["request_id"]) is None
    grant = world.grant()
    problem(world.revoke(grant.grant_id, {**grant.agent.headers, "Idempotency-Key": "k-2"}), 400,
            "idempotency_not_supported")  # fmt: skip
    state = _grant_state(world, grant)
    problem(world.execute(grant), 400, "idempotency_key_required")
    for bad in ("grt_abc", "x-GrT_y", "agp_abc", "k" * 129, "has space"):
        response = world.execute(grant, key=bad)
        problem(response, 400, "invalid_idempotency_key")
        assert bad not in response.text
    assert _grant_state(world, grant) == state


# ---- execution idempotency (§17.8, F-17, A17) ------------------------------------------------


def test_same_key_replays_byte_identically_and_writes_nothing(world: World) -> None:
    grant = world.grant()
    key = _key()

    first = world.execute(grant, key=key)

    assert first.status_code == 202, first.text
    body = first.json()
    assert set(body) == EXECUTION_KEYS
    assert first.headers["location"] == f"/v1/executions/{body['execution_id']}"
    assert (body["status"], body["attempt_count"], body["result"], body["failure_code"],
            body["completed_at"]) == ("PENDING", 0, None, None, None)  # fmt: skip
    assert (body["grant_id"], body["request_id"], body["agent_id"]) == (
        grant.grant_id, grant.request_id, grant.agent.agent_id,
    )  # fmt: skip
    (execution,) = world.executions(grant.request_id)
    assert str(execution["id"]) == body["execution_id"]
    assert (execution["status"], execution["attempt_count"], execution["lease_expires_at"],
            execution["outcome_uncertain"]) == ("PENDING", 0, None, False)  # fmt: skip
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "CLAIMED"
    assert granted["claimed_at"] < granted["expires_at"]
    assert world.request_row(grant.request_id)["status"] == "EXECUTING"
    assert world.hold(grant.request_id)["status"] == "HELD"
    assert len(world.audit("execution.requested", grant.request_id)) == 1
    state = _grant_state(world, grant)

    for token in (grant.token, _random_token()):  # the token is not in the request hash
        replay = world.execute(grant, key=key, token=token)
        assert replay.status_code == 202, replay.text
        assert replay.content == first.content
        assert replay.headers["location"] == first.headers["location"]
        assert replay.headers.get("idempotency-replayed") == "true"
    assert "idempotency-replayed" not in first.headers
    assert _grant_state(world, grant) == state
    assert len(world.audit("execution.requested", grant.request_id)) == 1
    assert world.audit("grant.rejected", grant.request_id) == []
    world.reconciled()


def test_same_key_with_another_body_or_grant_is_a_conflict(world: World) -> None:
    grant, other = world.grant(), world.grant()
    key = _key()
    assert world.execute(grant, key=key).status_code == 202
    state = (_grant_state(world, grant), _grant_state(world, other))

    problem(world.execute(grant, key=key, amount_minor=AMOUNT + 1), 409,
            "idempotency_key_conflict")  # fmt: skip
    problem(world.execute(other, key=key), 409, "idempotency_key_conflict")

    assert (_grant_state(world, grant), _grant_state(world, other)) == state
    conflicts = world.audit("execution.idempotency_conflict")
    assert len(conflicts) == 2
    digest = hashlib.sha256(key.encode()).hexdigest()
    assert {c["metadata"]["idempotency_key_sha256"] for c in conflicts} == {digest}
    audit_text = "\n".join(
        str(r["t"])
        for r in world.rows(
            "SELECT t::text AS t FROM agentpay.audit_events t WHERE tenant_id = %s",
            world.tenant_id,
        )
    )
    assert key not in audit_text  # only its SHA-256 is audited (ADR-084)
    world.reconciled()


def test_a_different_key_cannot_execute_a_claimed_grant(world: World) -> None:
    grant = world.grant()
    assert world.execute(grant, key=_key()).status_code == 202
    state = _grant_state(world, grant)
    body = problem(world.execute(grant, key=_key()), 409, "grant_not_usable")
    assert body["grant_status"] == "CLAIMED"
    assert _grant_state(world, grant) == state


# ---- expiry and revocation (F-11, F-12, F-88, F-95; ADR-114, ADR-115, ADR-134) ----------------


def test_the_claim_refuses_a_grant_at_its_expiry_instant(world: World) -> None:
    """T-18 at microsecond resolution: usable means ``now < expires_at`` (§17.2)."""
    inside, at_expiry = world.grant(), world.grant()
    inside_row = world.grant_row(inside.request_id)
    expiry_row = world.grant_row(at_expiry.request_id)
    assert inside_row is not None and expiry_row is not None
    try:
        world.clock.freeze(inside_row["expires_at"] - timedelta(microseconds=1))
        assert world.execute(inside, key=_key()).status_code == 202

        world.clock.freeze(max(expiry_row["expires_at"], world.clock.now()))
        state = _grant_state(world, at_expiry)
        body = problem(world.execute(at_expiry, key=_key()), 409, "grant_not_usable")
        assert body["grant_status"] == "EXPIRED"
        assert _grant_state(world, at_expiry) == state
        summary = world.get_purchase(at_expiry.request_id, at_expiry.agent.headers).json()
        assert summary["grant"]["status"] == "EXPIRED"  # derived; stored is still ISSUED
        assert summary["status"] == "AUTHORIZED"  # the request lives until its own deadline
        world.reconciled()
    finally:
        world.clock.thaw()


def test_a_grant_past_its_ttl_is_revocable_before_the_request_deadline(world: World) -> None:
    grant = world.grant()
    row = world.grant_row(grant.request_id)
    assert row is not None
    world.clock.advance_to(row["expires_at"] + timedelta(seconds=1))
    assert world.clock.now() < as_utc(world.get_purchase(
        grant.request_id, grant.agent.headers).json()["expires_at"])  # fmt: skip
    reserved = _reserved(world)

    response = world.revoke(grant.grant_id, grant.agent.headers)

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "REVOKED"
    assert world.request_row(grant.request_id)["status"] == "CANCELLED"
    assert world.hold(grant.request_id)["status"] == "RELEASED"
    assert _reserved(world) == reserved - AMOUNT
    assert len(world.audit("grant.revoked", grant.request_id)) == 1
    body = problem(world.execute(grant, key=_key()), 409, "grant_not_usable")
    assert body["grant_status"] == "REVOKED"
    world.reconciled()


@pytest.mark.parametrize("by", ["agent", "approver"])
def test_revoke_at_the_request_deadline_expires_instead(world: World, by: str) -> None:
    """ADR-134 (user decision 2026-12-24): a late revoke applies the expiry and answers
    ``409 grant_not_revocable`` with ``grant_status`` and ``request_status`` ``EXPIRED``."""
    grant = world.grant()
    deadline = world.request_row(grant.request_id)["expires_at"]
    reserved = _reserved(world)
    try:
        world.clock.freeze(deadline)  # now >= expires_at, the janitor has not run
        # Minted after the freeze: a human JWT lives 10 minutes, the deadline is an hour away.
        headers = grant.agent.headers if by == "agent" else world.human(world.approver)

        body = problem(world.revoke(grant.grant_id, headers), 409, "grant_not_revocable")

        assert (body["grant_status"], body["request_status"]) == ("EXPIRED", "EXPIRED")
        granted = world.grant_row(grant.request_id)
        assert granted is not None
        assert granted["status"] == "EXPIRED" and granted["closed_at"] is not None
        assert world.request_row(grant.request_id)["status"] == "EXPIRED"
        assert world.hold(grant.request_id)["status"] == "EXPIRED"
        assert _reserved(world) == reserved - AMOUNT
        for action in ("grant.expired", "purchase_request.expired", "reservation.expired"):
            (row,) = world.audit(action, grant.request_id)
            assert row["actor_type"] == "system", action
        (expired,) = world.audit("purchase_request.expired", grant.request_id)
        assert expired["metadata"]["source"] == "revoke_call"
        assert world.audit("grant.revoked", grant.request_id) == []

        state = (_grant_state(world, grant), world.audit("grant.expired", grant.request_id))
        again = problem(world.revoke(grant.grant_id, headers), 409, "grant_not_revocable")
        assert (again["grant_status"], again["request_status"]) == ("EXPIRED", "EXPIRED")
        body = problem(world.execute(grant, key=_key()), 409, "grant_not_usable")
        assert body["grant_status"] == "EXPIRED"
        assert run_janitor(_engine(world), world.clock, [world.tenant_id]).expired == 0
        assert (_grant_state(world, grant), world.audit("grant.expired", grant.request_id)) == state
        world.reconciled()
    finally:
        world.clock.thaw()


def test_revoke_is_idempotent_and_refused_once_claimed(world: World) -> None:
    grant = world.grant()
    first = world.revoke(grant.grant_id, grant.agent.headers)
    assert first.status_code == 200, first.text
    state = (_grant_state(world, grant), world.audit("grant.revoked", grant.request_id))
    second = world.revoke(grant.grant_id, grant.agent.headers)
    assert second.status_code == 200, second.text
    assert second.json() == first.json()
    assert (_grant_state(world, grant), world.audit("grant.revoked", grant.request_id)) == state

    claimed = world.grant()
    assert world.execute(claimed, key=_key()).status_code == 202
    state = _grant_state(world, claimed)
    body = problem(world.revoke(claimed.grant_id, claimed.agent.headers), 409,
                   "grant_not_revocable")  # fmt: skip
    assert (body["grant_status"], body["request_status"]) == ("CLAIMED", "EXECUTING")
    assert _grant_state(world, claimed) == state
    world.reconciled()


# ---- identity changes after issue --------------------------------------------------------------


def test_a_rotated_credential_is_401_but_the_grant_stays_the_agents(world: World) -> None:
    grant = world.grant()
    rotated = world.client.post(
        f"/v1/agents/{grant.agent.agent_id}/credentials/rotate",
        json={"replaces_credential_id": grant.agent.credential_id},
        headers=world.human(world.admin),
    )
    assert rotated.status_code == 201, rotated.text
    state = _grant_state(world, grant)
    problem(world.execute(grant, key=_key()), 401, "credential_revoked")
    problem(world.issue(grant.request_id), 401, "credential_revoked")
    assert _grant_state(world, grant) == state
    new_secret = rotated.json()["credential"]["secret"]
    response = world.execute(grant, key=_key(), headers={"Authorization": f"Bearer {new_secret}"})
    assert response.status_code == 202, response.text
    world.reconciled()


def test_an_agent_suspended_after_issue_is_denied_at_execute(world: World) -> None:
    grant = world.grant()
    reserved = _reserved(world)
    patched = world.client.patch(
        f"/v1/agents/{grant.agent.agent_id}",
        json={"status": "SUSPENDED"},
        headers=world.human(world.admin),
    )
    assert patched.status_code == 200, patched.text
    key = _key()

    body = problem(world.execute(grant, key=key), 409, "purchase_request_revalidation_denied")

    assert body["request_status"] == "DENIED"
    assert "AGENT_SUSPENDED" in body["reason_codes"]
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "REVOKED"
    assert world.hold(grant.request_id)["status"] == "RELEASED"
    assert _reserved(world) == reserved - AMOUNT
    assert world.executions(grant.request_id) == []
    stored = world.rows(
        "SELECT id FROM agentpay.idempotency_records WHERE tenant_id = %s AND idempotency_key = %s",
        world.tenant_id,
        key,
    )
    assert stored == []  # the committed-decision 409 is not stored for replay
    world.reconciled()


# ---- paths, media types, sizes ------------------------------------------------------------------


def test_unknown_and_malformed_ids_are_404(world: World) -> None:
    grant = world.grant()
    for path in (str(uuid.uuid4()), "not-a-uuid", "00000000-0000-0000-0000-00000000000g"):
        problem(world.execute(grant, key=_key(), grant_id=path), 404, "not_found")
        problem(world.revoke(path, grant.agent.headers), 404, "not_found")
        problem(world.get_execution(path, grant.agent.headers), 404, "not_found")
    problem(world.issue(str(uuid.uuid4())), 404, "not_found")
    problem(world.issue("not-a-uuid"), 404, "not_found")


def test_media_type_and_size_limits_on_execute(world: World) -> None:
    grant = world.grant()
    state = _grant_state(world, grant)
    url = f"/v1/authorizations/{grant.grant_id}/execute"
    headers = {**grant.agent.headers, "Idempotency-Key": _key()}
    response = world.client.post(
        url, content=b"grant_token=x", headers={**headers, "Content-Type": "text/plain"}
    )
    problem(response, 415, "unsupported_media_type")
    huge = b'{"grant_token": "' + b"A" * 70_000 + b'"}'
    response = _declared_oversize_post(
        world, url, {**headers, "Content-Type": "application/json"}, len(huge)
    )
    problem(response, 413, "payload_too_large")
    assert response.headers["connection"] == "close"
    assert _grant_state(world, grant) == state


def _declared_oversize_post(
    world: World, path: str, headers: dict[str, str], declared: int
) -> httpx.Response:
    """Sends the headers of a POST declaring ``declared`` body bytes, sends no body, and reads
    the answer. The API refuses an oversize ``Content-Length`` on the header alone and closes
    without reading the body (API_SPEC §1.6); a client that keeps writing the body after that
    gets an RST on Windows loopback, which can discard the queued 413 (WinError 10054). The
    same approach as the declared-oversize wire test in ``test_oversized_payload`` (the class
    of flake QA-M4-03-1 fixed)."""
    target = urlsplit(world.api.base_url)
    assert target.hostname is not None and target.port is not None
    connection = http.client.HTTPConnection(target.hostname, target.port, timeout=30)
    try:
        connection.putrequest("POST", path, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader("Content-Length", str(declared))
        connection.endheaders()
        answer = connection.getresponse()
        return httpx.Response(answer.status, headers=answer.getheaders(), content=answer.read())
    finally:
        connection.close()


def test_execution_readers(world: World) -> None:
    grant = world.grant()
    executed = world.execute(grant, key=_key())
    assert executed.status_code == 202, executed.text
    execution_id = executed.json()["execution_id"]
    for headers in (grant.agent.headers, world.human(world.approver), world.human(world.admin)):
        response = world.get_execution(execution_id, headers)
        assert response.status_code == 200, response.text
        assert set(response.json()) == EXECUTION_KEYS
        assert response.json()["execution_id"] == execution_id
    problem(world.get_execution(execution_id, world.new_agent().headers), 404, "not_found")
    problem(world.client.get(f"/v1/executions/{execution_id}?tenant_id={uuid.uuid4()}",
                             headers=grant.agent.headers), 422, "forbidden_field")  # fmt: skip


def _engine(world: World) -> sa.Engine:
    return sa.create_engine(world.api.settings.app_database_url(), poolclass=sa.NullPool)
