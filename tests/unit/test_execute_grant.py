"""Execute claim: what is decided before any read, the execution representation, the purchase
views' ``grant``/``execution`` members and the execution read, with in-memory fakes (task M5-05b;
DATA_MODEL §19.3, §19.9.2, §19.9.4; API_SPEC §17.4, §17.5, §17.8, §17.11).

The transaction itself (claim-first idempotency, token, binding, boundary, claim) runs against
real PostgreSQL in ``tests/integration/test_execute_grant.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Self

import pytest

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.errors import (
    ExecutionNotFoundError,
    InvalidExecutionRequestError,
    InvalidIdempotencyKeyError,
    InvariantViolationError,
)
from agentpay.application.execute_grant import (
    ExecuteGrant,
    ExecutionDraft,
    build_execution_input,
)
from agentpay.application.get_execution import ExecutionView, GetExecution
from agentpay.application.purchase_views import (
    PurchaseExecutionView,
    PurchaseGrantView,
    PurchaseRequestView,
    with_effective_grant_status,
)
from agentpay.application.repositories import ExecutionRow
from agentpay.audit.records import Actor
from agentpay.domain.canonical import execution_request_hash
from agentpay.domain.execution import AttemptErrorCode, ExecutionStatus, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.secret import Secret

NOW = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
TENANT = uuid.UUID("00000000-0000-7000-8000-000000000001")
OTHER_TENANT = uuid.UUID("00000000-0000-7000-8000-000000000002")
AGENT_A = uuid.UUID("00000000-0000-7000-8000-00000000000a")
AGENT_B = uuid.UUID("00000000-0000-7000-8000-00000000000b")
GRANT = uuid.UUID("00000000-0000-7000-8000-0000000000c1")
TOKEN = "grt_" + "A" * 43
MERCHANT = "merchant-flipkart-demo"


def _draft(**overrides: Any) -> ExecutionDraft:
    values: dict[str, Any] = {
        "grant_token": Secret(TOKEN),
        "merchant_id": MERCHANT,
        "amount_minor": 2_000_000,
        "currency": "INR",
    }
    values.update(overrides)
    return ExecutionDraft(**values)


def _agent(agent_id: uuid.UUID = AGENT_A, tenant_id: uuid.UUID = TENANT) -> AgentContext:
    return AgentContext(tenant_id, agent_id, uuid.uuid4(), "cid-execute")


def _human(tenant_id: uuid.UUID = TENANT) -> AdminContext:
    return AdminContext(tenant_id, Actor.human(uuid.uuid4()), "cid-human")


# ---- the body (API_SPEC §17.4), before any read ---------------------------------------------


def test_a_valid_body_is_normalised_and_the_token_reduced_to_its_secret() -> None:
    body = build_execution_input(_draft(currency="inr"))
    assert (body.merchant_id, body.amount_minor, body.currency) == (MERCHANT, 2_000_000, "INR")
    assert body.secret.reveal() == "A" * 43
    assert TOKEN not in repr(body) and "A" * 43 not in repr(body)
    assert TOKEN not in repr(_draft())


@pytest.mark.parametrize(
    "token",
    [
        "grt_" + "A" * 42,
        "grt_" + "A" * 44,
        "GRT_" + "A" * 43,
        "agp_" + "A" * 43,
        "grt_" + "A" * 42 + "=",
        "grt_" + "A" * 42 + "é",
        "grt_" + "A" * 43 + "\n",
        "",
    ],
)
def test_a_token_of_any_other_shape_is_a_validation_error_that_never_echoes_it(
    token: str,
) -> None:
    with pytest.raises(InvalidExecutionRequestError) as refused:
        build_execution_input(_draft(grant_token=Secret(token)))
    assert refused.value.field == "grant_token"
    assert token == "" or token not in str(refused.value)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("merchant_id", "Merchant-Upper"),
        ("merchant_id", ""),
        ("merchant_id", 7),
        ("amount_minor", 0),
        ("amount_minor", -1),
        ("amount_minor", 9_007_199_254_740_992),
        ("amount_minor", True),
        ("amount_minor", 2_000_000.0),
        ("amount_minor", "2000000"),
        ("currency", "IN"),
        ("currency", "INRR"),
        ("currency", "1NR"),
        ("currency", "ÍNR"),
        ("currency", None),
    ],
)
def test_each_binding_member_is_validated(field: str, value: object) -> None:
    with pytest.raises(InvalidExecutionRequestError) as refused:
        build_execution_input(_draft(**{field: value}))
    assert refused.value.field == field


class _NoDatabase:
    """A factory that fails the test if the use case opens a unit of work."""

    def __call__(self) -> Any:
        raise AssertionError("a refusal before BEGIN must not open a transaction")


class _Clock:
    def now(self) -> datetime:
        return NOW


class _Ids:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


class _Keyring:
    def current(self) -> tuple[str, Secret]:
        return "local", Secret(b"agentpay-local-only")

    def get(self, key_id: str) -> Secret | None:
        return Secret(b"agentpay-local-only") if key_id == "local" else None


def _use_case(factory: Callable[[], Any]) -> ExecuteGrant:
    return ExecuteGrant(factory, _Clock(), _Ids(), _Keyring(), lambda view: b"{}")


@pytest.mark.parametrize("key", ["", "a b", "x" * 129, "key-agp_1", "key-AGP_1", "é"])
def test_a_malformed_idempotency_key_is_refused_before_any_read(key: str) -> None:
    with pytest.raises(InvalidIdempotencyKeyError):
        _use_case(_NoDatabase())(_agent(), GRANT, key, _draft())


def test_a_malformed_body_is_refused_before_any_read() -> None:
    with pytest.raises(InvalidExecutionRequestError):
        _use_case(_NoDatabase())(_agent(), GRANT, "exec-key-1", _draft(amount_minor=0))


def test_execute_takes_an_agent_context_and_a_uuid() -> None:
    with pytest.raises(TypeError):
        _use_case(_NoDatabase())(_human(), GRANT, "exec-key-1", _draft())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        _use_case(_NoDatabase())(_agent(), str(GRANT), "exec-key-1", _draft())  # type: ignore[arg-type]


def test_the_request_hash_never_covers_the_token_and_binds_the_path_grant() -> None:
    """API_SPEC §17.8: two calls that differ only in the token hash alike, so no form of the
    token is ever stored; another grant or binding hashes differently."""
    one = build_execution_input(_draft(grant_token=Secret("grt_" + "A" * 43)))
    two = build_execution_input(_draft(grant_token=Secret("grt_" + "B" * 43)))

    def digest(body: Any, grant_id: uuid.UUID = GRANT) -> bytes:
        return execution_request_hash(
            grant_id=grant_id,
            merchant_id=body.merchant_id,
            amount_minor=body.amount_minor,
            currency=body.currency,
        )

    assert digest(one) == digest(two)
    assert digest(one) != digest(one, uuid.uuid4())
    assert digest(one) != digest(build_execution_input(_draft(amount_minor=2_000_001)))


# ---- the execution representation (API_SPEC §17.5) ------------------------------------------


def _execution(**overrides: Any) -> ExecutionRow:
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "tenant_id": TENANT,
        "agent_id": AGENT_A,
        "purchase_request_id": uuid.uuid4(),
        "grant_id": GRANT,
        "merchant_id": MERCHANT,
        "amount_minor": 2_000_000,
        "currency": "INR",
        "status": ExecutionStatus.PENDING,
        "attempt_count": 0,
        "next_attempt_at": NOW,
        "lease_expires_at": None,
        "outcome_uncertain": False,
        "last_error_code": None,
        "failure_code": None,
        "simulator_reference": None,
        "result_recorded_at": None,
        "created_at": NOW,
        "updated_at": NOW,
        "completed_at": None,
    }
    values.update(overrides)
    return ExecutionRow(**values)


def test_a_pending_execution_has_no_result_and_hides_dispatch_state() -> None:
    row = _execution(
        attempt_count=2,
        lease_expires_at=NOW + timedelta(seconds=30),
        next_attempt_at=NOW + timedelta(seconds=30),
        outcome_uncertain=True,
        last_error_code=AttemptErrorCode.TIMEOUT,
    )
    view = ExecutionView.of(row)
    assert view.status is ExecutionStatus.PENDING
    assert (view.attempt_count, view.result, view.failure_code) == (2, None, None)
    assert (view.execution_id, view.request_id, view.grant_id, view.agent_id) == (
        row.id,
        row.purchase_request_id,
        GRANT,
        AGENT_A,
    )
    names = set(ExecutionView.__slots__)
    assert not names & {"lease_expires_at", "next_attempt_at", "outcome_uncertain"}
    assert "last_error_code" not in names


def test_a_succeeded_execution_carries_the_simulator_result() -> None:
    recorded = NOW + timedelta(seconds=3)
    reference = f"sim_{uuid.uuid4()}"
    view = ExecutionView.of(
        _execution(
            status=ExecutionStatus.SUCCEEDED,
            attempt_count=1,
            simulator_reference=reference,
            result_recorded_at=recorded,
            completed_at=recorded,
        )
    )
    assert view.result is not None
    assert (view.result.simulator_reference, view.result.recorded_at) == (reference, recorded)
    assert view.completed_at == recorded


def test_a_failed_execution_carries_only_its_failure_code() -> None:
    view = ExecutionView.of(
        _execution(
            status=ExecutionStatus.FAILED,
            attempt_count=1,
            failure_code=FailureCode.MERCHANT_DECLINED,
            completed_at=NOW,
        )
    )
    assert (view.result, view.failure_code) == (None, FailureCode.MERCHANT_DECLINED)


def test_a_succeeded_row_without_its_result_is_an_invariant_violation() -> None:
    with pytest.raises(InvariantViolationError):
        ExecutionView.of(_execution(status=ExecutionStatus.SUCCEEDED, attempt_count=1))


# ---- GET /v1/executions/{id} (API_SPEC §17.5, §19.9.4) --------------------------------------


class _Executions:
    def __init__(self, rows: list[ExecutionRow]) -> None:
        self.rows = rows
        self.calls: list[tuple[uuid.UUID, uuid.UUID, uuid.UUID | None]] = []

    def get(
        self, tenant_id: uuid.UUID, execution_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> ExecutionRow | None:
        self.calls.append((tenant_id, execution_id, agent_id))
        for row in self.rows:
            if (row.tenant_id, row.id) == (tenant_id, execution_id) and (
                agent_id is None or row.agent_id == agent_id
            ):
                return row
        return None


class _ReadUnitOfWork:
    def __init__(self, executions: _Executions) -> None:
        self.execution_attempts = executions
        self.committed = False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def commit(self) -> None:
        self.committed = True


def test_get_execution_scopes_agents_to_their_own_and_humans_to_their_tenant() -> None:
    own = _execution()
    sibling = _execution(agent_id=AGENT_B)
    elsewhere = _execution(tenant_id=OTHER_TENANT)
    executions = _Executions([own, sibling, elsewhere])
    use_case = GetExecution(lambda: _ReadUnitOfWork(executions))  # type: ignore[arg-type,return-value]

    assert use_case(_agent(), own.id).execution_id == own.id
    assert use_case(_human(), sibling.id).execution_id == sibling.id
    for reader, target in (
        (_agent(), sibling.id),  # another agent's, same tenant
        (_agent(), elsewhere.id),  # another tenant's
        (_human(), elsewhere.id),
        (_agent(), uuid.uuid4()),  # unknown
    ):
        with pytest.raises(ExecutionNotFoundError):
            use_case(reader, target)
    # The scope always comes from the caller: the agent filter is the agent itself.
    assert executions.calls[0] == (TENANT, own.id, AGENT_A)
    assert executions.calls[1] == (TENANT, sibling.id, None)


def test_get_execution_takes_a_uuid() -> None:
    use_case = GetExecution(lambda: _ReadUnitOfWork(_Executions([])))  # type: ignore[arg-type,return-value]
    with pytest.raises(TypeError):
        use_case(_agent(), "not-a-uuid")  # type: ignore[arg-type]


# ---- purchase views (API_SPEC §17.11) -------------------------------------------------------


def _purchase(grant: PurchaseGrantView | None) -> PurchaseRequestView:
    return PurchaseRequestView(
        request_id=uuid.uuid4(),
        tenant_id=TENANT,
        agent_id=AGENT_A,
        merchant_id=MERCHANT,
        amount_minor=2_000_000,
        currency="INR",
        purpose="Replacement laptop",
        description=None,
        status=PurchaseStatus.AUTHORIZED,
        decision=Decision.AUTHORIZE,
        reason_codes=(ReasonCode.WITHIN_POLICY,),
        policy_version_id=uuid.uuid4(),
        policy_version=1,
        reservation=None,
        created_at=NOW,
        updated_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        grant=grant,
    )


def test_a_view_has_no_grant_or_execution_until_they_exist() -> None:
    view = _purchase(None)
    assert (view.grant, view.execution) == (None, None)
    assert with_effective_grant_status(view, NOW) is view


def test_a_stored_issued_grant_reads_expired_from_its_expires_at() -> None:
    expires_at = NOW + timedelta(minutes=5)
    view = _purchase(PurchaseGrantView(GRANT, GrantStatus.ISSUED, expires_at))

    before = with_effective_grant_status(view, expires_at - timedelta(microseconds=1))
    at = with_effective_grant_status(view, expires_at)

    assert before.grant is not None and before.grant.status is GrantStatus.ISSUED
    assert at.grant is not None and at.grant.status is GrantStatus.EXPIRED
    assert (at.grant.grant_id, at.grant.expires_at) == (GRANT, expires_at)
    assert view.grant is not None and view.grant.status is GrantStatus.ISSUED  # not mutated


@pytest.mark.parametrize("status", [GrantStatus.CLAIMED, GrantStatus.CONSUMED, GrantStatus.REVOKED])
def test_any_other_stored_grant_status_is_reported_as_stored(status: GrantStatus) -> None:
    view = _purchase(PurchaseGrantView(GRANT, status, NOW - timedelta(minutes=1)))
    current = with_effective_grant_status(view, NOW)
    assert current.grant is not None and current.grant.status is status


def test_the_execution_member_names_only_the_id_and_status() -> None:
    assert set(PurchaseExecutionView.__slots__) == {"execution_id", "status"}
    assert set(PurchaseGrantView.__slots__) == {"grant_id", "status", "expires_at"}
