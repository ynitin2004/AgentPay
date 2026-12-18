"""QA M4-05: the expiry operation's own status guard (DATA_MODEL §18.9 E1; AP-8).

E1 is ``UPDATE ... WHERE status = :from AND expires_at <= :now``. Every caller has already read
the locked row, so in the product the status condition only matters when a caller passes the
wrong ``from_status``; then the operation must refuse (``InvariantViolationError``) rather than
expire the request and write an audit row whose ``from_status`` is false. The janitor and race
suites cannot tell the guard is there (the request lock and the caller's re-read already decide),
which a mutation run showed: dropping it left them green. These tests fail without it.
"""

from __future__ import annotations

from collections.abc import Iterator

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.errors import InvariantViolationError
from agentpay.application.expire_purchase_request import ExpirySource, expire_purchase_request
from agentpay.domain.purchase import PurchaseStatus
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import PostgresInstance
from .test_request_expiry import NOW, Tenant, _make_tenant, reconciled

pytestmark = pytest.mark.integration


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def tenant(app: psycopg.Connection) -> Tenant:
    return _make_tenant(app)


@pytest.mark.parametrize(
    ("actual", "claimed"),
    [
        ("APPROVED", PurchaseStatus.PENDING_APPROVAL),
        ("PENDING_APPROVAL", PurchaseStatus.APPROVED),
    ],
)
def test_the_operation_refuses_a_due_request_that_is_not_in_the_claimed_status(
    engine: sa.Engine, tenant: Tenant, actual: str, claimed: PurchaseStatus
) -> None:
    tenant.bucket(reserved=700)
    due = tenant.purchase(700, status=actual)  # due: expires_at an hour before NOW

    with SqlUnitOfWork(engine) as uow:
        assert uow.purchase_requests.lock(tenant.tenant_id, due.request_id, skip_locked=False)
        with pytest.raises(InvariantViolationError):
            expire_purchase_request(
                uow,
                tenant.tenant_id,
                due.request_id,
                claimed,
                NOW,
                ExpirySource.APPROVAL_CALL,
                ids=UuidV7Generator(),
                correlation_id="qa-expiry-wrong-status",
            )

    assert tenant.request(due)[0] == actual
    assert tenant.hold(due) == ("HELD", None)
    assert tenant.reserved() == 700
    assert tenant.audit() == []

    # The right status still expires it, once, with a truthful audit row.
    with SqlUnitOfWork(engine) as uow:
        assert uow.purchase_requests.lock(tenant.tenant_id, due.request_id, skip_locked=False)
        expire_purchase_request(
            uow,
            tenant.tenant_id,
            due.request_id,
            PurchaseStatus(actual),
            NOW,
            ExpirySource.APPROVAL_CALL,
            ids=UuidV7Generator(),
            correlation_id="qa-expiry-right-status",
        )
        uow.commit()
    assert tenant.request(due) == ("EXPIRED", NOW)
    assert tenant.reserved() == 0
    [expired] = [row for row in tenant.audit() if row[0] == "purchase_request.expired"]
    assert expired[7]["from_status"] == actual
    reconciled(engine, tenant)
