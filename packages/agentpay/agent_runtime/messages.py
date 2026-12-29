"""Fixed operator text: decision explanations by reason code and the runner's step lines
(AGENT_RUNTIME §3.3, §4.6; OQ-M8-10, ADR-178).

Every line is built from backend fields and these templates only, never from model output, so
a model cannot make the runner report a status the backend did not give. No line carries a
credential, a grant token, a problem ``detail`` or a response body. Lines have no prefix; the
caller adds ``demo:``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Final

DECISION_TEMPLATES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "WITHIN_POLICY": "This purchase is within my policy.",
        "AMOUNT_ABOVE_APPROVAL_THRESHOLD": (
            "This purchase needs a human approver. I cannot approve it."
        ),
        "AMOUNT_EXCEEDS_TRANSACTION_MAX": "The amount is above my per-purchase limit.",
        "DAILY_LIMIT_EXCEEDED": "This purchase would exceed my daily budget.",
        "MERCHANT_NOT_ALLOWED": "This merchant is not on my allowed list.",
        "MERCHANT_BLOCKED": "This merchant is blocked for me.",
        "CURRENCY_NOT_ALLOWED": "My policy does not allow this currency.",
        "CURRENCY_NOT_SUPPORTED": "This currency is not supported.",
        "POLICY_NOT_CONFIGURED": "I have no spending policy yet.",
        "POLICY_EXPIRED": "My spending policy has expired.",
        "AGENT_SUSPENDED": "I am suspended and cannot buy anything.",
        "AGENT_REVOKED": "I have been revoked and cannot buy anything.",
    }
)


def explain(reason_codes: Iterable[str]) -> tuple[str, ...]:
    """One sentence per reason code; an unknown code is shown as the code itself."""
    return tuple(DECISION_TEMPLATES.get(code, code) for code in reason_codes)


def _codes(reason_codes: Iterable[str]) -> str:
    return ", ".join(reason_codes) or "none"


def self_check_line(agent_status: str, scopes: Iterable[str]) -> str:
    return f"agent self-check: {agent_status}, scopes {', '.join(sorted(scopes))}"


def allowed_merchants_line(count: int, merchant_id: str, allowed: bool) -> str:
    return f"allowed merchants: {count}; {merchant_id} {'is' if allowed else 'is not'} in the list"


def created_line(request_id: str, status: str, decision: str, reason_codes: Iterable[str]) -> str:
    return f"purchase {request_id} created: {status} ({decision}; {_codes(reason_codes)})"


def explanation_line(reason_codes: Iterable[str]) -> str:
    return "decision: " + " ".join(explain(reason_codes))


def waiting_line(request_id: str) -> str:
    return f"purchase {request_id} waiting for human approval"


def approval_result_line(request_id: str, status: str, approval_outcome: str | None) -> str:
    return (
        f"purchase {request_id} approval result: {status} "
        f"(approval outcome {approval_outcome or 'none'})"
    )


def grant_line(grant_id: str, status: str, expires_at: str) -> str:
    return f"grant {grant_id} issued: {status} until {expires_at}"


def execution_claimed_line(execution_id: str, status: str, replayed: bool) -> str:
    return f"execution {execution_id} claimed: {status}" + (" (replayed)" if replayed else "")


def execution_final_line(
    execution_id: str, status: str, attempt_count: int, failure_code: str | None
) -> str:
    return (
        f"execution {execution_id}: {status} after {attempt_count} attempt(s), "
        f"failure_code {failure_code}"
    )


def purchase_final_line(request_id: str, status: str) -> str:
    return f"purchase {request_id}: {status}"


def failed_line(step: str, status: str, code: str | None) -> str:
    """AGENT_RUNTIME §3.3 ``FAILED: <step> -> <status> <problem code>``, without the prefix."""
    return f"FAILED: {step} -> {status}" + (f" {code}" if code else "")
