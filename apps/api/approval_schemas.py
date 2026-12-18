"""Transport schemas of the approval endpoints (API_SPEC §16.1-§16.4).

Approve and deny take an optional body whose only member is ``note``. This model checks shape
only: a string, no other member (``422 validation_error``). Server-owned names (``status``,
``approver_id``, ...) are refused earlier as ``422 forbidden_field`` (§1.4), and an explicit
``null`` is refused by the request-input checks (omit the member instead). The §16.3 text rules
(length, control characters, edges, ``agp_``) are ``agentpay.domain.approval.validate_note``,
run by the use case.

The responses are the purchase representation (``apps.api.purchase_schemas``): approve and
deny return it with ``approval`` filled, the queue lists it.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, StrictStr


class ApprovalActionBody(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    note: StrictStr | None = None
    """Absent means none."""
