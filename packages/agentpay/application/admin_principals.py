"""The first step shared by the admin CLI use cases (DATA_MODEL §9.10).

``human_principals`` rows are created only here, never at login (ADR-061): the CLI is the only
way to give a human authority (ADR-057), so a row exists exactly for humans it has named.
"""

from __future__ import annotations

from datetime import datetime

from agentpay.application.errors import InvariantViolationError
from agentpay.application.ports import IdGenerator
from agentpay.application.repositories import HumanPrincipalRow
from agentpay.application.unit_of_work import UnitOfWork


def upsert_and_lock_principal(
    uow: UnitOfWork, ids: IdGenerator, issuer: str, subject: str, now: datetime
) -> HumanPrincipalRow:
    """Insert the ``(issuer, subject)`` principal unless it exists, then lock it.

    A new row starts without the platform-admin flag; only ``SetPlatformAdmin`` sets it, and
    records that it did. Two concurrent runs meet on the unique key and end with one row.
    """
    uow.human_principals.add_if_absent(
        HumanPrincipalRow(
            id=ids.new_id(),
            issuer=issuer,
            subject=subject,
            platform_admin=False,
            created_at=now,
            updated_at=now,
        )
    )
    principal = uow.human_principals.lock(issuer, subject)
    if principal is None:
        # Nothing deletes a principal (DATA_MODEL §4), so the row just upserted must be there.
        raise InvariantViolationError("an upserted human principal is missing")
    return principal
