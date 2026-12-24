"""QA M5-09 (pass A): issue and re-issue races over HTTP against real PostgreSQL
(FAILURE_MATRIX F-18, F-79; API_SPEC §17.3.1; DATA_MODEL §19.9.1 "two concurrent issue calls
serialise at step 2"; ADR-118).

Every racer is a real thread with its own HTTP connection to the production API builder on a
loopback port; a barrier starts them together. Afterwards PostgreSQL is read back, and each
returned token is probed without consuming the grant: an execute whose body asserts a wrong
amount answers ``403 invalid_grant`` for a dead token (step 5) and ``409
grant_binding_mismatch`` for the live one (step 6, after the token check). Exactly one token
may be live. Reconciliation (a), (b), (c'), (d'), (e) runs at the end.

``503 purchase_request_busy`` is legal only after a 2 s lock wait; with millisecond
transactions it should not happen, so it fails the test rather than being accepted.
"""

from __future__ import annotations

import uuid
from collections import Counter
from functools import partial
from typing import Any

import pytest

from tests.integration.conftest import _isolated_from_local_configuration, app, postgres
from tests.integration.m5_qa_support import (
    AMOUNT,
    World,
    api_server,
    execute_call,
    fake_clock,
    issue_call,
    jwt_key_file,
    problem,
    race,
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

ROUNDS = 8
CALLERS = 6


def _probe(world: World, grant_id: str, token: str, binding: dict[str, Any]) -> str:
    """``live`` or ``dead``, without claiming: the binding is deliberately wrong."""
    response = world.client.post(
        f"/v1/authorizations/{grant_id}/execute",
        json={"grant_token": token, **binding, "amount_minor": binding["amount_minor"] + 1},
        headers={**world.agent.headers, "Idempotency-Key": f"probe-{uuid.uuid4().hex}"},
    )
    if response.status_code == 409:
        problem(response, 409, "grant_binding_mismatch")
        return "live"
    problem(response, 403, "invalid_grant")
    return "dead"


def test_concurrent_issue_calls_make_one_grant_with_exactly_one_live_token(world: World) -> None:
    for _ in range(ROUNDS):
        request_id = world.purchase()["request_id"]
        call = partial(issue_call, request_id=request_id, agent=world.agent)

        answers = race(world.api, [call] * CALLERS)

        assert Counter(r.status_code for r in answers) == {201: 1, 200: CALLERS - 1}, [
            (r.status_code, r.text) for r in answers
        ]
        bodies = [r.json() for r in answers]
        for unchanged in ("grant_id", "created_at", "expires_at", "status", "amount_minor"):
            assert len({b[unchanged] for b in bodies}) == 1, unchanged
        tokens = [b["grant_token"] for b in bodies]
        assert len(set(tokens)) == CALLERS
        (row,) = world.rows(
            "SELECT * FROM agentpay.authorization_grants WHERE purchase_request_id = %s",
            uuid.UUID(request_id),
        )
        assert row["status"] == "ISSUED"
        assert len(world.audit("grant.issued", request_id)) == 1
        assert len(world.audit("grant.reissued", request_id)) == CALLERS - 1

        binding = {k: bodies[0][k] for k in ("merchant_id", "amount_minor", "currency")}
        verdicts = [_probe(world, bodies[0]["grant_id"], t, binding) for t in tokens]
        assert verdicts.count("live") == 1, verdicts
        live = tokens[verdicts.index("live")]
        executed = world.client.post(
            f"/v1/authorizations/{bodies[0]['grant_id']}/execute",
            json={"grant_token": live, **binding},
            headers={**world.agent.headers, "Idempotency-Key": f"k-{uuid.uuid4().hex}"},
        )
        assert executed.status_code == 202, executed.text
    world.reconciled()


def test_reissue_racing_execute_never_lets_a_dead_token_claim(world: World) -> None:
    outcomes: Counter[str] = Counter()
    for _ in range(ROUNDS * 2):
        grant = world.grant()

        executed, reissued = race(
            world.api,
            [
                partial(execute_call, grant=grant),
                partial(issue_call, request_id=grant.request_id, agent=grant.agent),
            ],
        )

        executions = world.executions(grant.request_id)
        row = world.grant_row(grant.request_id)
        assert row is not None
        if executed.status_code == 202:
            # Claimed means EXECUTING: §17.3 / §19.9.1 step 4 answers on the request status.
            body = problem(reissued, 409, "purchase_request_not_approved")
            assert body["request_status"] == "EXECUTING"
            assert row["status"] == "CLAIMED" and len(executions) == 1
            outcomes["execute-first"] += 1
        else:
            problem(executed, 403, "invalid_grant")
            assert reissued.status_code == 200, reissued.text
            assert row["status"] == "ISSUED" and executions == []
            new_token = reissued.json()["grant_token"]
            again = world.execute(grant, key=f"k-{uuid.uuid4().hex}", token=new_token)
            assert again.status_code == 202, again.text
            outcomes["reissue-first"] += 1
    assert sum(outcomes.values()) == ROUNDS * 2, outcomes
    assert sum(int(b["reserved_minor"]) for b in world.bucket()) == AMOUNT * ROUNDS * 2
    world.reconciled()
