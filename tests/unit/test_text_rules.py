"""The shared text validator and the ``grt_`` rule (M5-00c; ADR-120, DATA_MODEL §19.15).

Every stored text field refuses each Unicode ``Cc`` character (parity with the database's
``[[:cntrl:]]``) and, as a defensive choice the database does not mirror, U+2028, U+2029 and
U+FFF9-U+FFFB. Every place that refuses or redacts ``agp_`` does the same for ``grt_``. No
refusal echoes the value. Characters are built with ``chr`` so the source stays ASCII.
"""

from __future__ import annotations

import json
import logging
import sys
import unicodedata
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from agentpay.application.create_purchase_request import (
    PurchaseDraft,
    build_purchase_input,
    check_idempotency_key,
)
from agentpay.application.errors import InvalidIdempotencyKeyError, InvalidPurchaseRequestError
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import (
    Actor,
    AuditRecord,
    SecurityEventReason,
    SecurityEventRecord,
    normalise_request_path,
)
from agentpay.domain.approval import InvalidNoteError, validate_note
from agentpay.domain.credential_marker import contains_secret_prefix
from agentpay.domain.text import ControlCharacterError, refuse_control_characters
from agentpay.identity.human_tokens import InvalidHumanIdentifierError, check_human_identifier
from agentpay.identity.names import InvalidNameError, normalize_name
from agentpay.observability.correlation import accept_or_generate
from agentpay.observability.logging import JsonFormatter

MARKER = "Zq7marker"
"""Put after the probe in every refused value; a message containing it echoed the value."""

ALL_CC = [
    chr(code) for code in range(sys.maxunicode + 1) if unicodedata.category(chr(code)) == "Cc"
]
EXTRA_CONTROLS = [chr(code) for code in (0x2028, 0x2029, 0xFFF9, 0xFFFA, 0xFFFB)]
REFUSED_CHARACTERS = ALL_CC + EXTRA_CONTROLS

FULL_WIDTH_GRT = "".join(chr(code) for code in (0xFF47, 0xFF52, 0xFF54, 0xFF3F))
GRANT_SPELLINGS = {
    "lower": "grt_",
    "upper": "GRT_",
    "mixed": "gRt_",
    "soft hyphen": "g" + chr(0x00AD) + "rt_",
    "zero-width joiner": "gr" + chr(0x200D) + "t_",
    "full width": FULL_WIDTH_GRT,
}
GRANT_TOKEN_SECRET = "GtSecretGt" + "q" * 23 + "GtSecretGt"
"""43 base64url characters, distinctive so a search of the output cannot miss them."""


def _ids(characters: list[str]) -> list[str]:
    return [f"U+{ord(character):04X}" for character in characters]


def _purchase(purpose: str = "Buy a laptop", description: str | None = None) -> None:
    build_purchase_input(
        PurchaseDraft(
            merchant_id="acme-store",
            amount_minor=1000,
            currency="INR",
            purpose=purpose,
            description=description,
        )
    )


def _purpose(value: str) -> None:
    _purchase(purpose=value)


def _description(value: str) -> None:
    _purchase(description=value)


def _issuer(value: str) -> None:
    check_human_identifier(value, "issuer")


def _subject(value: str) -> None:
    check_human_identifier(value, "subject")


# (validator, the error it raises) per field. Tenant and agent names share normalize_name.
TEXT_FIELDS: dict[str, tuple[Callable[[str], object], type[ValueError]]] = {
    "name": (normalize_name, InvalidNameError),
    "purpose": (_purpose, InvalidPurchaseRequestError),
    "description": (_description, InvalidPurchaseRequestError),
    "note": (validate_note, InvalidNoteError),
    "issuer": (_issuer, InvalidHumanIdentifierError),
    "subject": (_subject, InvalidHumanIdentifierError),
}
SECRET_CHECKED_FIELDS = ["name", "purpose", "description", "note"]


def _refused(field: str, value: str) -> str:
    """The refusal message for ``value`` in ``field``; fails if the value was accepted."""
    validate, error = TEXT_FIELDS[field]
    with pytest.raises(error) as raised:
        validate(value)
    message = str(raised.value)
    assert MARKER not in message
    assert value not in message
    if isinstance(raised.value, InvalidPurchaseRequestError):
        assert raised.value.field == field
    return message


# ---- the shared validator ---------------------------------------------------------------------


def test_cc_is_the_sixty_five_c0_del_and_c1_characters() -> None:
    expected = [*range(0x00, 0x20), 0x7F, *range(0x80, 0xA0)]
    assert [ord(character) for character in ALL_CC] == expected


@pytest.mark.parametrize("character", REFUSED_CHARACTERS, ids=_ids(REFUSED_CHARACTERS))
def test_the_shared_validator_refuses_each_character_without_echo(character: str) -> None:
    value = f"Buy{character}{MARKER}"
    with pytest.raises(ControlCharacterError) as raised:
        refuse_control_characters(value)
    assert isinstance(raised.value, ValueError)
    assert MARKER not in str(raised.value)


@pytest.mark.parametrize(
    "value",
    [
        "Plain text",
        "Bot " + chr(0x2764) + chr(0xFE0F),
        "co" + chr(0x00AD) + "operate",
        "a" + chr(0x200D) + "b",
        chr(0xFFF8) + chr(0xFFFC),  # neighbours of U+FFF9-U+FFFB
        chr(0x2027) + chr(0x202A),  # neighbours of U+2028-U+2029 (U+202A is Cf, not refused here)
        "",
    ],
)
def test_the_shared_validator_accepts_text_without_those_characters(value: str) -> None:
    refuse_control_characters(value)


# ---- each field refuses each character --------------------------------------------------------


@pytest.mark.parametrize("character", REFUSED_CHARACTERS, ids=_ids(REFUSED_CHARACTERS))
@pytest.mark.parametrize("field", list(TEXT_FIELDS))
def test_each_field_refuses_each_control_character_without_echo(field: str, character: str) -> None:
    message = _refused(field, f"Buy{character}{MARKER}")
    assert "control" in message.lower()


# ---- the grt_ prefix in stored text -----------------------------------------------------------


@pytest.mark.parametrize("spelling", list(GRANT_SPELLINGS.values()), ids=list(GRANT_SPELLINGS))
def test_contains_secret_prefix_finds_grt_in_every_spelling(spelling: str) -> None:
    assert contains_secret_prefix(f"x {spelling} y")


@pytest.mark.parametrize("spelling", ["agp_", "AGP_", "a" + chr(0x00AD) + "gp_"])
def test_contains_secret_prefix_still_finds_agp(spelling: str) -> None:
    assert contains_secret_prefix(spelling)


@pytest.mark.parametrize("text", ["grt", "gr t_", "g-r-t_", "grant_", "rt_", "great_", ""])
def test_contains_secret_prefix_passes_near_misses(text: str) -> None:
    assert not contains_secret_prefix(text)


@pytest.mark.parametrize("spelling", list(GRANT_SPELLINGS.values()), ids=list(GRANT_SPELLINGS))
@pytest.mark.parametrize("field", SECRET_CHECKED_FIELDS)
def test_each_stored_text_field_refuses_grt_without_echo(field: str, spelling: str) -> None:
    message = _refused(field, f"Pay {spelling}{MARKER}")
    assert "credential" in message.lower()


@pytest.mark.parametrize("field", ["issuer", "subject"])
def test_human_identifiers_are_not_checked_for_the_prefix(field: str) -> None:
    """DATA_MODEL §19.15: identity-provider values, never shown as text."""
    validate, _ = TEXT_FIELDS[field]
    validate("grt_user-1")


def test_stored_text_without_a_secret_prefix_is_unchanged() -> None:
    assert normalize_name("Great grants team") == "Great grants team"
    assert validate_note("granted after review") == "granted after review"


# ---- Idempotency-Key and correlation IDs ------------------------------------------------------


@pytest.mark.parametrize("key", ["grt_", "GRT_abc", "k-gRt_1", "x" * 120 + "grt_"])
def test_an_idempotency_key_containing_grt_is_refused(key: str) -> None:
    with pytest.raises(InvalidIdempotencyKeyError) as raised:
        check_idempotency_key(key)
    assert key not in str(raised.value)


@pytest.mark.parametrize("key", ["grt-1", "gr_t", "grant_1", "agp-1"])
def test_idempotency_keys_near_the_prefixes_are_kept(key: str) -> None:
    assert check_idempotency_key(key) == key


@pytest.mark.parametrize(
    "candidate", ["grt_" + GRANT_TOKEN_SECRET, "GRT_x", "req-1.gRt_", "x" * 120 + "Grt_1"]
)
def test_a_correlation_id_containing_grt_is_replaced(candidate: str) -> None:
    replaced = accept_or_generate(candidate)
    assert replaced != candidate
    uuid.UUID(replaced)


@pytest.mark.parametrize("candidate", ["grt-1", "gr_t", "req_grant"])
def test_correlation_ids_near_grt_are_kept(candidate: str) -> None:
    assert accept_or_generate(candidate) == candidate


# ---- audit and security-event records ---------------------------------------------------------

NOW = datetime(2026, 12, 24, 9, 30, tzinfo=UTC)
REQUEST = {"request_method": "GET", "request_path": "/v1/agents/me"}


def _security_event(**overrides: str) -> SecurityEventRecord:
    columns: dict[str, str] = {"correlation_id": "req-1", **REQUEST, **overrides}
    return SecurityEventRecord(
        id=uuid.uuid4(),
        created_at=NOW,
        reason=SecurityEventReason.MISSING_AUTHORIZATION,
        **columns,  # type: ignore[arg-type]
    )


def _audit(correlation_id: str) -> AuditRecord:
    return AuditRecord(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        created_at=NOW,
        actor=Actor.agent(uuid.uuid4()),
        action=AuditAction.AUTH_REJECTED,
        resource_type=ResourceType.AGENT_CREDENTIAL,
        resource_id=uuid.uuid4(),
        correlation_id=correlation_id,
        metadata={"reason": "agent_revoked"},
    )


@pytest.mark.parametrize("correlation_id", ["grt_" + GRANT_TOKEN_SECRET, "req-GRT_1", "grt_"])
def test_both_records_refuse_a_correlation_id_containing_grt(correlation_id: str) -> None:
    with pytest.raises(ValueError, match="correlation_id") as security:
        _security_event(correlation_id=correlation_id)
    assert correlation_id not in str(security.value)
    with pytest.raises(ValueError, match="correlation_id") as audit:
        _audit(correlation_id)
    assert correlation_id not in str(audit.value)


@pytest.mark.parametrize("path", ["/v1/grt_x", "/v1/x/GRT_", "/grt_" + GRANT_TOKEN_SECRET])
def test_a_security_event_refuses_a_request_path_containing_grt(path: str) -> None:
    with pytest.raises(ValueError, match="request_path") as raised:
        _security_event(request_path=path)
    assert path not in str(raised.value)


@pytest.mark.parametrize(
    ("decoded", "stored"),
    [
        ("/v1/x/grt_" + GRANT_TOKEN_SECRET, "/v1/x/[REDACTED]"),
        ("/v1/x/GRT_abc/y", "/v1/x/[REDACTED]/y"),
        ("/v1/a-grt_b.c", "/v1/a-[REDACTED].c"),
        ("/v1/\ngrt_x", "/v1/%0A[REDACTED]"),
        ("/v1/grt_1/agp_2", "/v1/[REDACTED]/[REDACTED]"),
        ("/v1/grt-1/gr_t", "/v1/grt-1/gr_t"),
    ],
)
def test_a_request_path_with_grt_is_stored_redacted(decoded: str, stored: str) -> None:
    path = normalise_request_path(decoded)
    assert path == stored
    assert _security_event(request_path=path).request_path == stored


# ---- the log scrubber -------------------------------------------------------------------------


def _log_line(message: str, **extra: object) -> str:
    record = logging.makeLogRecord(
        {"name": "test", "levelname": "INFO", "msg": message, "args": None}
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return JsonFormatter().format(record)


@pytest.mark.parametrize("prefix", ["grt_", "GRT_", "Grt_"])
def test_a_log_line_with_a_grant_token_shows_only_the_prefix(prefix: str) -> None:
    line = _log_line(f"issued {prefix}{GRANT_TOKEN_SECRET} for request")
    entry = json.loads(line)
    assert entry["message"] == "issued grt_[REDACTED] for request"
    assert GRANT_TOKEN_SECRET not in line


def test_a_grant_token_in_free_text_fields_and_bearer_values_is_scrubbed() -> None:
    token = "grt_" + GRANT_TOKEN_SECRET
    line = _log_line(f"Authorization: Bearer {token}", note=f"pasted {token} here")
    entry = json.loads(line)
    assert GRANT_TOKEN_SECRET not in line
    assert entry["note"] == "pasted grt_[REDACTED] here"
    assert "[REDACTED][REDACTED]" not in line
