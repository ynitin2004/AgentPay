"""Policy document validation (API_SPEC §13.1) and canonical form (DATA_MODEL §16.7 (2))."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import pytest

from agentpay.domain.money import Money
from agentpay.policy.document import (
    CurrencyLimit,
    PolicyDocument,
    PolicyError,
    PolicyErrorCode,
    PolicyVersion,
    canonical_form,
)

VERSION_ID = UUID("00000000-0000-4000-8000-000000000005")


def inr_limit(max_minor: int = 100_000, threshold: int = 80_000) -> CurrencyLimit:
    return CurrencyLimit(
        per_transaction_max=Money(max_minor, "INR"),
        approval_threshold=Money(threshold, "INR"),
        daily_limit=Money(500_000, "INR"),
    )


def version(
    *,
    limits: tuple[CurrencyLimit, ...] | None = None,
    allowed: tuple[str, ...] = ("shop-a",),
    blocked: tuple[str, ...] = ("shop-x",),
    valid_until: datetime | None = None,
) -> PolicyVersion:
    doc = PolicyDocument.build(
        limits=limits if limits is not None else (inr_limit(),),
        allowed_merchants=allowed,
        blocked_merchants=blocked,
        valid_until=valid_until,
    )
    return PolicyVersion(version_id=VERSION_ID, document=doc)


def _code(exc: pytest.ExceptionInfo[PolicyError]) -> PolicyErrorCode:
    return exc.value.code


# --- validation ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"limits": ()}, PolicyErrorCode.NO_LIMITS),
        ({"limits": (inr_limit(), inr_limit())}, PolicyErrorCode.DUPLICATE_CURRENCY),
        ({"allowed": ()}, PolicyErrorCode.NO_ALLOWED_MERCHANTS),
        ({"allowed": ("a", "a")}, PolicyErrorCode.DUPLICATE_MERCHANT),
        ({"allowed": ("Shop",)}, PolicyErrorCode.INVALID_MERCHANT_ID),
        ({"allowed": ("shop-",)}, PolicyErrorCode.INVALID_MERCHANT_ID),
        ({"allowed": ("a" * 65,)}, PolicyErrorCode.INVALID_MERCHANT_ID),
        ({"allowed": ("shop\n",)}, PolicyErrorCode.INVALID_MERCHANT_ID),
        ({"allowed": tuple(f"m{i}" for i in range(101))}, PolicyErrorCode.TOO_MANY_MERCHANTS),
        ({"blocked": ("shop-a",)}, PolicyErrorCode.MERCHANT_BOTH_ALLOWED_AND_BLOCKED),
        ({"valid_until": datetime(2027, 1, 1)}, PolicyErrorCode.INVALID_TIMESTAMP),
        ({"allowed": "shop-a"}, PolicyErrorCode.INVALID_MERCHANT_LIST),
        ({"blocked": "shop-x"}, PolicyErrorCode.INVALID_MERCHANT_LIST),
    ],
)
def test_malformed_document_refused(kwargs: dict[str, object], code: PolicyErrorCode) -> None:
    with pytest.raises(PolicyError) as exc:
        version(**kwargs)  # type: ignore[arg-type]
    assert _code(exc) is code


def test_limit_accepts_hundred_merchants_and_threshold_zero() -> None:
    policy = version(allowed=tuple(f"m{i}" for i in range(100)), blocked=())
    assert len(policy.document.allowed_merchants) == 100
    assert inr_limit(threshold=0).approval_threshold == Money(0, "INR")


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (
            (Money(100, "INR"), Money(101, "INR"), Money(1, "INR")),
            PolicyErrorCode.THRESHOLD_ABOVE_MAXIMUM,
        ),
        ((Money(0, "INR"), Money(0, "INR"), Money(1, "INR")), PolicyErrorCode.INVALID_LIMIT),
        ((Money(1, "INR"), Money(0, "INR"), Money(0, "INR")), PolicyErrorCode.INVALID_LIMIT),
        ((Money(1, "INR"), Money(0, "USD"), Money(1, "INR")), PolicyErrorCode.INVALID_LIMIT),
    ],
)
def test_malformed_limit_refused(args: tuple[Money, Money, Money], code: PolicyErrorCode) -> None:
    with pytest.raises(PolicyError) as exc:
        CurrencyLimit(*args)
    assert _code(exc) is code


def test_direct_construction_stores_immutable_copies() -> None:
    limits = [inr_limit()]
    allowed = ["shop-a"]
    blocked = {"shop-x"}
    doc = PolicyDocument(
        limits=limits,  # type: ignore[arg-type]
        allowed_merchants=allowed,  # type: ignore[arg-type]
        blocked_merchants=blocked,  # type: ignore[arg-type]
        valid_until=None,
    )
    limits.clear()
    allowed.append("shop-evil")
    blocked.add("shop-a")
    assert isinstance(doc.limits, tuple)
    assert doc.allowed_merchants == frozenset({"shop-a"})
    assert doc.blocked_merchants == frozenset({"shop-x"})
    assert doc.limit_for("INR") == inr_limit()


def test_direct_construction_refuses_duplicate_merchants_in_a_sequence() -> None:
    with pytest.raises(PolicyError) as exc:
        PolicyDocument(
            limits=(inr_limit(),),
            allowed_merchants=("shop-a", "shop-a"),  # type: ignore[arg-type]
            blocked_merchants=frozenset(),
            valid_until=None,
        )
    assert _code(exc) is PolicyErrorCode.DUPLICATE_MERCHANT


# --- canonical form --------------------------------------------------------------------------


def test_canonical_form_matches_data_model_example() -> None:
    doc = PolicyDocument.build(
        limits=(
            CurrencyLimit(
                Money(8_000_000, "INR"), Money(2_500_000, "INR"), Money(15_000_000, "INR")
            ),
        ),
        allowed_merchants=("b-demo", "a-demo"),
    )
    assert canonical_form(doc) == {
        "allowed_merchants": ["a-demo", "b-demo"],
        "blocked_merchants": [],
        "limits": [
            {
                "approval_threshold_minor": 2_500_000,
                "currency": "INR",
                "daily_limit_minor": 15_000_000,
                "per_transaction_max_minor": 8_000_000,
            }
        ],
        "valid_until": None,
    }


def test_canonical_form_sorts_limits_and_merchants_and_uses_utc_microseconds() -> None:
    usd = CurrencyLimit(Money(10, "USD"), Money(5, "USD"), Money(10, "USD"))
    ist = timezone(timedelta(hours=5, minutes=30))
    doc = PolicyDocument.build(
        limits=(usd, inr_limit()),
        allowed_merchants=("shop-b", "shop-a", "a-1"),
        blocked_merchants=("z", "shop-x"),
        valid_until=datetime(2027, 1, 1, 5, 30, tzinfo=ist),
    )
    form = canonical_form(doc)
    assert [x["currency"] for x in form["limits"]] == ["INR", "USD"]  # type: ignore[index, union-attr]
    assert form["allowed_merchants"] == ["a-1", "shop-a", "shop-b"]
    assert form["blocked_merchants"] == ["shop-x", "z"]
    assert form["valid_until"] == "2027-01-01T00:00:00.000000Z"


def test_canonical_form_is_independent_of_input_order_and_offset() -> None:
    usd = CurrencyLimit(Money(10, "USD"), Money(5, "USD"), Money(10, "USD"))
    at = datetime(2027, 1, 1, tzinfo=UTC)
    one = PolicyDocument.build(
        limits=(usd, inr_limit()), allowed_merchants=("b", "a"), valid_until=at
    )
    two = PolicyDocument.build(
        limits=(inr_limit(), usd),
        allowed_merchants=("a", "b"),
        valid_until=at.astimezone(timezone(timedelta(hours=-3))),
    )
    assert canonical_form(one) == canonical_form(two)


def test_canonical_form_is_json_ready_with_integers_only() -> None:
    form = canonical_form(version().document)
    text = json.dumps(form, sort_keys=True, allow_nan=False)
    assert json.loads(text) == form
    for entry in form["limits"]:  # type: ignore[union-attr]
        for key, value in entry.items():  # type: ignore[union-attr]
            if key.endswith("_minor"):
                assert type(value) is int
