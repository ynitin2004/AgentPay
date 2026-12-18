"""Record a platform-level security event (ADR-058, ADR-064, DATA_MODEL §3.7, §11.2).

The callers own the transaction: authentication writes the event in its own short
transaction (DATA_MODEL §7.3, §9.6), post-authentication rejections in ``record_rejection``
(§9.8), and the CLI with the privilege change it describes (§9.10).

The counter is incremented first, when the decision is made, so the count survives an insert
that fails or a transaction that rolls back (§11.2). A failed insert therefore still shows up
in ``agentpay_security_events_total``, which matters most when the database is the thing that
is failing.
"""

from __future__ import annotations

from collections.abc import Callable

from agentpay.application.ports import SecurityEventCounter
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.audit.records import SecurityEventReason, SecurityEventRecord


def record_security_event(
    uow: UnitOfWork, counter: SecurityEventCounter, event: SecurityEventRecord
) -> None:
    """Count ``event`` and add it to ``uow``. The caller commits."""
    count_then_record(uow, counter, event.reason, lambda: event)


def count_then_record(
    uow: UnitOfWork,
    counter: SecurityEventCounter,
    reason: SecurityEventReason,
    build: Callable[[], SecurityEventRecord],
) -> None:
    """Count ``reason``, then build the record and add it to ``uow``. The caller commits.

    For request-derived events (QA-M1-18-5): the count happens before any request data is
    checked, so even a record that could not be built is still counted.
    """
    counter.increment(reason)
    event = build()
    if event.reason is not reason:
        raise ValueError("the built security event names a different reason")
    uow.security_events.add(event)
