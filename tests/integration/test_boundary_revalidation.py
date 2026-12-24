"""Boundary re-evaluation at both boundaries, every row of DATA_MODEL §19.7 (task M5-05b; F-82;
API_SPEC §17.7; ADR-027, ADR-117, ADR-123). Real PostgreSQL as ``agentpay_app``.

Each case changes the agent or its policy after the request became ``APPROVED`` (issue boundary)
or ``AUTHORIZED`` (execute boundary), then calls the boundary:

- B1 (hard code: merchant blocked, maximum lowered, agent suspended, policy expired) and B2
  (daily limit lowered under the held total): request ``DENIED``, hold released once, at execute
  the grant ``REVOKED``, audit ``purchase_request.revalidation_denied``, ``409``.
- B3 (approval now required and the request has one) and B5 (``AUTHORIZE``): the call proceeds.
- B4 (approval now required, none recorded): request ``CANCELLED``, hold released, at execute
  the grant ``REVOKED``, audit ``purchase_request.cancelled``, ``409 approval_required``.

At execute the committed ``409`` is never stored: the idempotency claim is deleted before
``COMMIT``, so no ``execution.create`` record remains and no execution exists.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from datetime import timedelta

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.errors import (
    ApprovalRequiredError,
    GrantNotUsableError,
    PurchaseRequestNotApprovedError,
    PurchaseRequestRevalidationDeniedError,
)
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import PurchaseStatus, ReasonCode
from agentpay.infrastructure.db.engine import create_app_engine

from .conftest import PostgresInstance
from .test_approve_deny import AMOUNT, DECIDED, MERCHANT, OTHER_MERCHANT
from .test_execute_grant import ExecuteWorld
from .test_issue_grant import ISSUED_AT, SMALL, RowLock, in_thread

pytestmark = pytest.mark.integration

BOUNDARIES = ["issue", "execute"]
CHANGED_AT = ISSUED_AT + timedelta(seconds=20)
CALLED_AT = ISSUED_AT + timedelta(seconds=40)


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def world(engine: sa.Engine, app: psycopg.Connection) -> ExecuteWorld:
    return ExecuteWorld(engine, app)


class Case:
    """One request brought to a boundary: ``prepare`` makes it ``APPROVED`` (issue) or
    ``AUTHORIZED`` (execute); ``call`` invokes that boundary."""

    def __init__(self, world: ExecuteWorld, boundary: str, *, approval_backed: bool) -> None:
        self.world = world
        self.boundary = boundary
        if approval_backed:
            self.request_id = world.purchase(AMOUNT)  # REQUIRE_HUMAN_APPROVAL
            world.approve(self.request_id)
            world.clock.current = DECIDED + timedelta(seconds=10)
        else:
            self.request_id = world.approved(SMALL)
            world.clock.current = ISSUED_AT
        self.amount = AMOUNT if approval_backed else SMALL
        self.grant_id: uuid.UUID | None = None
        self.token = ""
        if boundary == "execute":
            issued = world.issue(self.request_id)
            self.grant_id = issued.view.grant_id
            token = issued.token.reveal()
            assert isinstance(token, str)
            self.token = token
        self.base = world.clock.current

    def at(self, offset: timedelta) -> None:
        self.world.clock.current = self.base + offset

    def call(self) -> object:
        if self.boundary == "issue":
            return self.world.issue(self.request_id)
        assert self.grant_id is not None
        return self.world.execute(self.grant_id, self.token, amount_minor=self.amount)

    def assert_refused(self, request_status: str) -> None:
        world = self.world
        assert world.request(self.request_id)["status"] == request_status
        reservation = world.reservation(self.request_id)
        assert (reservation["status"], reservation["closed_at"]) == (
            "RELEASED",
            world.clock.current,
        )
        assert world.reserved() == 0
        assert world.executions(self.request_id) == []
        assert world.execute_records() == []  # the claim was deleted: the key stays free
        if self.boundary == "execute":
            grant = world.grant(self.request_id)
            assert (grant["status"], grant["closed_at"]) == ("REVOKED", world.clock.current)
        else:
            assert world.grants(self.request_id) == []

    def assert_proceeded(self) -> None:
        world = self.world
        if self.boundary == "issue":
            assert world.request(self.request_id)["status"] == "AUTHORIZED"
            assert world.grant(self.request_id)["status"] == "ISSUED"
        else:
            assert world.request(self.request_id)["status"] == "EXECUTING"
            assert world.grant(self.request_id)["status"] == "CLAIMED"
            assert len(world.executions(self.request_id)) == 1
        assert world.reservation(self.request_id)["status"] == "HELD"


def _suspend(world: ExecuteWorld) -> None:
    world.conn.execute(
        "UPDATE agentpay.agents SET status = 'SUSPENDED', updated_at = %s WHERE id = %s",
        (world.clock.current, world.agent_id),
    )


B1_CHANGES: dict[str, tuple[Callable[[ExecuteWorld], object], ReasonCode]] = {
    # A merchant cannot be both allowed and blocked, so it leaves the allow-list too.
    "merchant_blocked": (
        lambda w: w.policy(allowed=(OTHER_MERCHANT,), blocked=(MERCHANT,)),
        ReasonCode.MERCHANT_BLOCKED,
    ),
    "maximum_lowered": (
        lambda w: w.policy(maximum=SMALL - 1, threshold=SMALL - 1),
        ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX,
    ),
    "agent_suspended": (_suspend, ReasonCode.AGENT_SUSPENDED),
    "policy_expired": (
        lambda w: w.policy(valid_until=CALLED_AT - timedelta(seconds=1)),
        ReasonCode.POLICY_EXPIRED,
    ),
}


@pytest.mark.parametrize("boundary", BOUNDARIES)
@pytest.mark.parametrize("change", sorted(B1_CHANGES))
def test_b1_a_hard_code_denies_releases_and_at_execute_revokes(
    world: ExecuteWorld, boundary: str, change: str
) -> None:
    case = Case(world, boundary, approval_backed=False)
    apply, code = B1_CHANGES[change]
    world.clock.current = CHANGED_AT
    apply(world)
    world.clock.current = CALLED_AT

    with pytest.raises(PurchaseRequestRevalidationDeniedError) as refused:
        case.call()

    assert code in refused.value.reason_codes
    assert refused.value.request_status is PurchaseStatus.DENIED
    case.assert_refused("DENIED")
    [audit] = world.audit("purchase_request.revalidation_denied")
    assert audit["metadata"]["boundary"] == boundary
    assert audit["metadata"]["decision"] == "DENY"
    assert audit["metadata"]["grant_id"] == (None if case.grant_id is None else str(case.grant_id))
    assert code.value in audit["metadata"]["reason_codes"]
    assert world.audit("execution.requested") == []
    world.reconciled()


@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_b2_a_lowered_daily_limit_denies_with_daily_limit_exceeded_alone(
    world: ExecuteWorld, boundary: str
) -> None:
    case = Case(world, boundary, approval_backed=False)
    world.clock.current = CHANGED_AT
    world.policy(daily=SMALL - 1)
    world.clock.current = CALLED_AT

    with pytest.raises(PurchaseRequestRevalidationDeniedError) as refused:
        case.call()

    assert refused.value.reason_codes == (ReasonCode.DAILY_LIMIT_EXCEEDED,)
    case.assert_refused("DENIED")
    world.reconciled()


@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_b2_a_limit_equal_to_the_held_total_still_fits(world: ExecuteWorld, boundary: str) -> None:
    """B' counts this hold already: ``committed + reserved <= limit`` is the test."""
    case = Case(world, boundary, approval_backed=False)
    world.clock.current = CHANGED_AT
    world.policy(daily=SMALL)
    world.clock.current = CALLED_AT
    case.call()
    case.assert_proceeded()


@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_b3_an_approval_backed_request_proceeds(world: ExecuteWorld, boundary: str) -> None:
    case = Case(world, boundary, approval_backed=True)
    case.at(timedelta(seconds=20))

    case.call()

    case.assert_proceeded()
    action = "grant.issued" if boundary == "issue" else "execution.requested"
    audits = world.audit(action)
    assert audits[-1]["metadata"]["revalidation_decision"] == "REQUIRE_HUMAN_APPROVAL"
    assert audits[-1]["metadata"]["revalidation_reason_codes"] == [
        "AMOUNT_ABOVE_APPROVAL_THRESHOLD"
    ]
    world.reconciled(request_level=False, approvals=False)


@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_b4_an_approval_now_required_and_absent_cancels_and_at_execute_revokes(
    world: ExecuteWorld, boundary: str
) -> None:
    case = Case(world, boundary, approval_backed=False)
    world.clock.current = CHANGED_AT
    world.policy(threshold=SMALL - 1)
    world.clock.current = CALLED_AT

    with pytest.raises(ApprovalRequiredError) as refused:
        case.call()

    assert refused.value.request_status is PurchaseStatus.CANCELLED
    case.assert_refused("CANCELLED")
    [audit] = world.audit("purchase_request.cancelled")
    assert audit["metadata"] == {
        "boundary": boundary,
        "reason": "approval_required",
        "grant_id": None if case.grant_id is None else str(case.grant_id),
        "reservation_id": str(world.reservation(case.request_id)["id"]),
    }
    world.reconciled()


@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_b5_an_unchanged_authorize_proceeds(world: ExecuteWorld, boundary: str) -> None:
    case = Case(world, boundary, approval_backed=False)
    world.clock.current = CALLED_AT
    case.call()
    case.assert_proceeded()
    world.reconciled(request_level=False)


def test_a_retry_after_a_committed_execute_refusal_gets_the_current_answer(
    world: ExecuteWorld,
) -> None:
    """API_SPEC §17.7: the boundary ``409`` is not stored, so the same key retried meets the
    revoked grant (``409 grant_not_usable``) and the issue call meets a terminal request."""
    case = Case(world, "execute", approval_backed=False)
    world.clock.current = CHANGED_AT
    world.policy(allowed=(OTHER_MERCHANT,), blocked=(MERCHANT,))
    world.clock.current = CALLED_AT
    with pytest.raises(PurchaseRequestRevalidationDeniedError):
        case.call()

    with pytest.raises(GrantNotUsableError) as again:
        case.call()
    assert again.value.grant_status is GrantStatus.REVOKED
    with pytest.raises(PurchaseRequestNotApprovedError) as issue:
        world.issue(case.request_id)
    assert issue.value.request_status is PurchaseStatus.DENIED
    assert len(world.audit("purchase_request.revalidation_denied")) == 1
    assert world.execute_records() == []


def test_the_execute_boundary_judges_the_policy_at_the_instant_after_the_locks(
    world: ExecuteWorld, postgres: PostgresInstance
) -> None:
    """ADR-123: a policy whose ``valid_until`` passes while the call waits on the request lock
    is judged expired, because ``now`` is read after the request and grant locks."""
    case = Case(world, "execute", approval_backed=False)
    world.clock.current = CHANGED_AT
    world.policy(valid_until=CALLED_AT)
    world.clock.current = CALLED_AT - timedelta(seconds=1)
    with RowLock(postgres, case.request_id) as lock:
        thread, outcome = in_thread(case.call)
        lock.wait_for_waiter()
        world.clock.current = CALLED_AT
    thread.join(timeout=30)

    error = outcome.get("error")
    assert isinstance(error, PurchaseRequestRevalidationDeniedError), outcome
    assert ReasonCode.POLICY_EXPIRED in error.reason_codes
    case.assert_refused("DENIED")
