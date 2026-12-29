"""``whsec_`` joins the secret-prefix set (ADR-180; API_SPEC §21.9.1; DATA_MODEL §22.5).

Task M8-06a: the webhook signing secret's prefix is refused wherever ``agp_`` and ``grt_`` are
(stored names and free text with the ADR-090 folding, ``Idempotency-Key``, correlation IDs,
event payloads) and redacted by the log filter and in stored request paths. The database
backstops are ``tests/integration/test_m8_migration.py``'s.

Secret-shaped values are built at run time from low-entropy parts, so no realistic secret
literal is committed. Invisible and look-alike characters are built with ``chr``.
"""

from __future__ import annotations

import pytest

from agentpay.application.create_purchase_request import (
    PurchaseDraft,
    build_purchase_input,
    check_idempotency_key,
)
from agentpay.application.errors import InvalidIdempotencyKeyError, InvalidPurchaseRequestError
from agentpay.audit.records import REDACTED_MARKER, normalise_request_path
from agentpay.domain.approval import InvalidNoteError, validate_note
from agentpay.domain.credential_marker import (
    SECRET_PREFIXES,
    WEBHOOK_SECRET_PREFIX,
    contains_plain_secret_prefix,
    contains_secret_prefix,
)
from agentpay.identity.names import InvalidNameError, normalize_name
from agentpay.observability.correlation import accept_or_generate
from agentpay.observability.logging import REDACTED, redact, scrub_text

SOFT_HYPHEN = chr(0x00AD)
ZERO_WIDTH_SPACE = chr(0x200B)
# Full-width "whsec" and the full-width low line: NFKC folds them to "whsec_".
FULL_WIDTH_PREFIX = "".join(chr(0xFF41 + ord(c) - ord("a")) for c in "whsec") + chr(0xFF3F)
# The API_SPEC §21.9.1 shape (43 base64url characters), low entropy on purpose.
SECRET_TAIL = "Ab0-_" * 8 + "Ab0"
WEBHOOK_SECRET = WEBHOOK_SECRET_PREFIX + SECRET_TAIL


def test_the_prefix_set_is_exactly_the_three_secret_prefixes() -> None:
    assert SECRET_PREFIXES == ("agp_", "grt_", "whsec_")
    assert SECRET_PREFIXES[-1] is WEBHOOK_SECRET_PREFIX
    assert len(WEBHOOK_SECRET) == 49


@pytest.mark.parametrize(
    "text",
    [
        "whsec_",
        "xWHSEC_y",
        "pasted Whsec_" + SECRET_TAIL,
        f"wh{SOFT_HYPHEN}sec_",
        f"whsec{ZERO_WIDTH_SPACE}_",
        FULL_WIDTH_PREFIX,
    ],
    ids=["bare", "upper-inside", "mixed-case", "soft-hyphen", "zero-width", "full-width"],
)
def test_folded_text_holding_the_prefix_is_refused(text: str) -> None:
    assert contains_secret_prefix(text)


@pytest.mark.parametrize("text", ["whsec", "wh_sec_", "web hook secret", "whse_c"])
def test_text_without_the_prefix_is_accepted(text: str) -> None:
    assert not contains_secret_prefix(text)
    assert not contains_plain_secret_prefix(text)


@pytest.mark.parametrize("text", ["whsec_", "key-WHSEC_1", "a.WhSeC_b"])
def test_plain_ascii_values_holding_the_prefix_are_refused(text: str) -> None:
    assert contains_plain_secret_prefix(text)


# ---- the places that apply the set -----------------------------------------------------------


def test_a_name_holding_the_prefix_is_refused() -> None:
    with pytest.raises(InvalidNameError):
        normalize_name(f"Team wh{SOFT_HYPHEN}sec_ bot")


@pytest.mark.parametrize("field", ["purpose", "description"])
def test_purchase_free_text_holding_the_prefix_is_refused(field: str) -> None:
    values = {"purpose": "Buy a laptop", "description": None} | {field: "see " + WEBHOOK_SECRET}
    draft = PurchaseDraft(
        merchant_id="acme-store",
        amount_minor=1000,
        currency="INR",
        purpose=str(values["purpose"]),
        description=values["description"],
    )
    with pytest.raises(InvalidPurchaseRequestError):
        build_purchase_input(draft)


def test_an_approval_note_holding_the_prefix_is_refused() -> None:
    with pytest.raises(InvalidNoteError):
        validate_note("approved, secret " + FULL_WIDTH_PREFIX + "x")


@pytest.mark.parametrize("key", ["whsec_1", "retry.WHSEC_2", "a-Whsec_b"])
def test_an_idempotency_key_holding_the_prefix_is_refused(key: str) -> None:
    with pytest.raises(InvalidIdempotencyKeyError):
        check_idempotency_key(key)


def test_a_correlation_id_holding_the_prefix_is_replaced() -> None:
    candidate = "corr." + WEBHOOK_SECRET
    accepted = accept_or_generate(candidate)
    assert accepted != candidate
    assert "whsec" not in accepted.lower()


# ---- redaction --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "secret={}",
        "rotated, new secret {} shown once",
        '{{"note": "{}"}}',
        "Authorization: Bearer {}",
        "Bearer {}",
        "https://hooks.example.com/in?sig={}",
    ],
)
def test_the_log_filter_redacts_a_webhook_secret_in_free_text(template: str) -> None:
    for secret in (WEBHOOK_SECRET, WEBHOOK_SECRET.upper(), "WhSec_" + SECRET_TAIL):
        scrubbed = scrub_text(template.format(secret))
        assert SECRET_TAIL not in scrubbed
        assert SECRET_TAIL.upper() not in scrubbed
        assert REDACTED in scrubbed


def test_the_log_filter_keeps_the_prefix_and_drops_everything_after_it() -> None:
    assert scrub_text(f"got {WEBHOOK_SECRET} back") == f"got whsec_{REDACTED} back"
    # Any letter case becomes the canonical prefix; a second pass changes nothing.
    once = scrub_text("x " + WEBHOOK_SECRET.upper())
    assert once == f"x whsec_{REDACTED}"
    assert scrub_text(once) == once


def test_a_bearer_webhook_secret_is_redacted_once() -> None:
    assert scrub_text("Bearer " + WEBHOOK_SECRET) == f"Bearer whsec_{REDACTED}"


def test_redact_scrubs_a_webhook_secret_under_an_innocent_key() -> None:
    assert redact({"note": "secret " + WEBHOOK_SECRET}) == {"note": f"secret whsec_{REDACTED}"}


@pytest.mark.parametrize(
    "path",
    [
        "/v1/webhook-endpoints/" + WEBHOOK_SECRET,
        "/v1/x/" + WEBHOOK_SECRET.upper() + "/y",
        "/v1/x/%" + WEBHOOK_SECRET,
    ],
    ids=["plain", "upper", "after-percent"],
)
def test_a_stored_request_path_loses_a_webhook_secret(path: str) -> None:
    stored = normalise_request_path(path)
    assert REDACTED_MARKER in stored
    assert SECRET_TAIL not in stored
    assert not contains_plain_secret_prefix(stored)
