"""ADR-090 applied to purchase ``purpose`` and ``description`` (coordinator decision for M2-08):
``agp_`` hidden by default-ignorable code points or compatibility look-alikes is refused; the
stored text is never changed by the check.

Invisible and look-alike characters are built with ``chr`` so the source stays ASCII.
"""

from __future__ import annotations

import pytest

from agentpay.application.create_purchase_request import PurchaseDraft, build_purchase_input
from agentpay.application.errors import InvalidPurchaseRequestError
from agentpay.domain.credential_marker import contains_credential_prefix

SOFT_HYPHEN = chr(0x00AD)
ZERO_WIDTH_SPACE = chr(0x200B)
ZERO_WIDTH_JOINER = chr(0x200D)
WORD_JOINER = chr(0x2060)
BOM = chr(0xFEFF)
FULL_WIDTH_PREFIX = "".join(chr(code) for code in (0xFF41, 0xFF47, 0xFF50, 0xFF3F))
HEART_EMOJI = chr(0x2764) + chr(0xFE0F)


def _draft(purpose: str = "Buy a laptop", description: str | None = None) -> PurchaseDraft:
    return PurchaseDraft(
        merchant_id="acme-store",
        amount_minor=1000,
        currency="INR",
        purpose=purpose,
        description=description,
    )


@pytest.mark.parametrize(
    "text",
    [
        "agp_",
        "xAGP_y",
        f"ag{SOFT_HYPHEN}p_",
        f"a{ZERO_WIDTH_JOINER}gp_",
        FULL_WIDTH_PREFIX,
        f"A{SOFT_HYPHEN}G{ZERO_WIDTH_SPACE}P_",
    ],
)
def test_hidden_prefix_is_found(text: str) -> None:
    assert contains_credential_prefix(text)


@pytest.mark.parametrize("text", ["agp", "ag p_", "a-g-p_", f"Bot {HEART_EMOJI}", ""])
def test_text_without_the_prefix_passes(text: str) -> None:
    assert not contains_credential_prefix(text)


@pytest.mark.parametrize("hidden", [SOFT_HYPHEN, ZERO_WIDTH_JOINER, WORD_JOINER, BOM])
def test_purpose_with_hidden_prefix_is_refused_without_echo(hidden: str) -> None:
    purpose = f"pay with ag{hidden}p_secretvalue"
    with pytest.raises(InvalidPurchaseRequestError) as raised:
        build_purchase_input(_draft(purpose=purpose))
    assert raised.value.field == "purpose"
    assert "secretvalue" not in str(raised.value)


def test_description_with_hidden_prefix_is_refused() -> None:
    with pytest.raises(InvalidPurchaseRequestError) as raised:
        build_purchase_input(_draft(description=f"note ag{SOFT_HYPHEN}p_x"))
    assert raised.value.field == "description"


def test_full_width_prefix_in_purpose_is_refused() -> None:
    with pytest.raises(InvalidPurchaseRequestError):
        build_purchase_input(_draft(purpose=f"x {FULL_WIDTH_PREFIX} y"))


def test_inner_invisible_character_without_prefix_is_stored_unchanged() -> None:
    purpose = f"co{SOFT_HYPHEN}operate on {ZERO_WIDTH_JOINER}supplies"
    stored = build_purchase_input(_draft(purpose=purpose))
    assert stored.purpose == purpose
