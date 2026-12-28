"""The audit read allow-list and the approver set (task M7-00b; API_SPEC §19.1a, §19.3;
ADR-167, ADR-169 (3); DATA_MODEL §21.1 AR-1, AR-2)."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from agentpay.audit.actions import (
    APPROVER_AUDIT_RESOURCE_TYPES,
    METADATA_KEYS,
    READ_METADATA_KEYS,
    AuditAction,
    ResourceType,
    is_valid_action_filter,
    visible_metadata,
)

_CONFLICT_ACTIONS = (
    AuditAction.PURCHASE_REQUEST_IDEMPOTENCY_CONFLICT,
    AuditAction.APPROVAL_IDEMPOTENCY_CONFLICT,
    AuditAction.EXECUTION_IDEMPOTENCY_CONFLICT,
)


def test_every_action_has_a_read_list_inside_its_write_list() -> None:
    assert set(READ_METADATA_KEYS) == set(METADATA_KEYS) == set(AuditAction)
    for action, keys in READ_METADATA_KEYS.items():
        assert keys <= METADATA_KEYS[action], action


def test_no_read_list_holds_the_idempotency_key_hash() -> None:
    assert all("idempotency_key_sha256" not in keys for keys in READ_METADATA_KEYS.values())
    # The only difference from the write lists is that one key (OQ-M7-3).
    for action, keys in METADATA_KEYS.items():
        assert keys - READ_METADATA_KEYS[action] <= {"idempotency_key_sha256"}
    for action in _CONFLICT_ACTIONS:
        assert "idempotency_key_sha256" in METADATA_KEYS[action]


def test_visible_metadata_drops_the_hash_and_unlisted_keys() -> None:
    stored = {"operation": "approve", "idempotency_key_sha256": "ab" * 32, "secret": "x"}
    assert visible_metadata(AuditAction.APPROVAL_IDEMPOTENCY_CONFLICT.value, stored) == {
        "operation": "approve"
    }
    assert visible_metadata(AuditAction.PURCHASE_REQUEST_IDEMPOTENCY_CONFLICT.value, stored) == {}


def test_visible_metadata_keeps_listed_values_unchanged() -> None:
    stored = {
        "decision": "AUTHORIZE",
        "reason_codes": ["A"],
        "amount_minor": 6_499_900,
        "currency": "INR",
        "purpose": "never stored, dropped if it were",
    }
    shown = visible_metadata(AuditAction.PURCHASE_REQUEST_CREATED.value, stored)
    assert shown == {
        "decision": "AUTHORIZE",
        "reason_codes": ["A"],
        "amount_minor": 6_499_900,
        "currency": "INR",
    }
    assert type(shown["amount_minor"]) is int


def test_an_unknown_action_shows_no_metadata() -> None:
    assert visible_metadata("future.action", {"name": "x"}) == {}
    assert visible_metadata("", {"name": "x"}) == {}


@given(st.dictionaries(st.text(max_size=30), st.integers(), max_size=12))
def test_visible_metadata_is_always_a_subset_of_the_read_list(stored: dict[str, int]) -> None:
    for action in AuditAction:
        shown = visible_metadata(action.value, stored)
        assert set(shown) <= READ_METADATA_KEYS[action]
        assert all(stored[key] == value for key, value in shown.items())


def test_the_approver_set_is_purchases_and_holds_only() -> None:
    assert (
        frozenset({ResourceType.PURCHASE_REQUEST, ResourceType.SPENDING_RESERVATION})
        == APPROVER_AUDIT_RESOURCE_TYPES
    )


def test_action_filter_format() -> None:
    assert is_valid_action_filter("approval.approved")
    assert is_valid_action_filter("future.never_written")
    assert is_valid_action_filter("a.b.c")
    assert is_valid_action_filter("a." + "b" * 62)
    for bad in ("approval", "Approval.approved", "a..b", ".a.b", "a.b.", "a-b.c", "a.b ", "1.a"):
        assert not is_valid_action_filter(bad), bad
    assert not is_valid_action_filter("a." + "b" * 63)
    assert not is_valid_action_filter("approval.approvéd")
