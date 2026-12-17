"""Scopes, names, and agent state-machine rules (DATA_MODEL §1, §8.1; API_SPEC §4.1, §6.8)."""

from __future__ import annotations

import unicodedata

import pytest

from agentpay.identity.agents import (
    AgentStatus,
    IllegalAgentTransitionError,
    compute_agent_changes,
    require_transition,
)
from agentpay.identity.names import MAX_NAME_LENGTH, InvalidNameError, normalize_name
from agentpay.identity.scopes import MAX_SCOPES, InvalidScopesError, Scope, validate_scopes

ACUTE = "\N{COMBINING ACUTE ACCENT}"
E_ACUTE = "\N{LATIN SMALL LETTER E WITH ACUTE}"

# ---- scopes --------------------------------------------------------------------------------


def test_m1_accepts_exactly_the_two_purchase_scopes() -> None:
    assert {scope.value for scope in Scope} == {"purchase:create", "purchase:read"}
    assert MAX_SCOPES == 16


def test_scopes_are_returned_sorted() -> None:
    assert validate_scopes(["purchase:read", "purchase:create"]) == (
        Scope.PURCHASE_CREATE,
        Scope.PURCHASE_READ,
    )
    assert validate_scopes([]) == ()


@pytest.mark.parametrize(
    "values",
    [
        ["purchase:read", "purchase:read"],
        ["execution:create"],
        ["Purchase:Read"],
        ["purchase:read "],
        [None],
        [1],
        "purchase:read",  # a bare string is not a list of scopes
    ],
)
def test_invalid_scopes_are_rejected(values: object) -> None:
    with pytest.raises(InvalidScopesError):
        validate_scopes(values)  # type: ignore[arg-type]


def test_more_than_sixteen_scopes_are_rejected_before_anything_else() -> None:
    with pytest.raises(InvalidScopesError, match="16"):
        validate_scopes(["purchase:read"] * 17)


# ---- names ---------------------------------------------------------------------------------


def test_names_are_nfc_normalised() -> None:
    decomposed = f"Cafe{ACUTE} agent"
    assert normalize_name(decomposed) == unicodedata.normalize("NFC", decomposed)
    assert normalize_name(decomposed) == f"Caf{E_ACUTE} agent"


def test_name_length_is_counted_in_code_points_after_normalisation() -> None:
    assert MAX_NAME_LENGTH == 100
    assert normalize_name(f"e{ACUTE}" * 100) == E_ACUTE * 100  # 200 code points before NFC
    with pytest.raises(InvalidNameError):
        normalize_name("a" * 101)
    assert normalize_name("a" * 100) == "a" * 100


@pytest.mark.parametrize(
    "value",
    [
        "",
        " leading",
        "trailing ",
        "\tTab",
        "line\nbreak",
        "nul\x00",
        "del\x7f",
        "c1\x85control",  # C1 controls match PostgreSQL [[:cntrl:]] in a UTF-8 locale
        "nbsp\N{NO-BREAK SPACE}",
        "\N{EM SPACE}em-space",
        "\N{ZERO WIDTH SPACE}zwsp",
        "zwsp\N{ZERO WIDTH SPACE}",
        "\N{ZERO WIDTH NO-BREAK SPACE}bom",
        "line-sep\N{LINE SEPARATOR}",
        "\N{IDEOGRAPHIC SPACE}ideographic",
    ],
)
def test_invalid_names_are_rejected(value: str) -> None:
    with pytest.raises(InvalidNameError):
        normalize_name(value)


def test_inner_spaces_and_joiners_are_allowed() -> None:
    # Only the edges are restricted; an inner space or a zero-width joiner (emoji
    # sequences) is a legitimate part of a display name.
    assert normalize_name("a b") == "a b"
    assert normalize_name("a\N{ZERO WIDTH JOINER}b") == "a\N{ZERO WIDTH JOINER}b"


BIDI_CONTROLS = [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
HANGUL_FILLERS = [0x115F, 0x1160, 0x3164, 0xFFA0]


@pytest.mark.parametrize("code_point", BIDI_CONTROLS + HANGUL_FILLERS, ids=hex)
def test_bidi_controls_and_hangul_fillers_are_rejected_anywhere(code_point: int) -> None:
    # Display spoofing: a bidi override reorders what an approver reads, and a Hangul filler
    # renders as blank while not being whitespace or Cf, so the edge rule misses it.
    for value in (chr(code_point) + "bot", "b" + chr(code_point) + "ot", "bot" + chr(code_point)):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


@pytest.mark.parametrize("code_point", [0xD800, 0xDBFF, 0xDC00, 0xDFFF], ids=hex)
def test_lone_surrogates_are_rejected_anywhere(code_point: int) -> None:
    # A surrogate cannot be encoded as UTF-8, so it would reach the driver and fail as a 500.
    for value in (chr(code_point) + "bot", "b" + chr(code_point) + "ot", "bot" + chr(code_point)):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


def test_name_error_does_not_echo_the_value() -> None:
    with pytest.raises(InvalidNameError) as info:
        normalize_name("secret-ish\x00value")
    assert "secret-ish" not in str(info.value)


def test_non_string_name_is_rejected() -> None:
    with pytest.raises(InvalidNameError):
        normalize_name(42)  # type: ignore[arg-type]


# ---- agent state machine -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (AgentStatus.ACTIVE, AgentStatus.SUSPENDED),
        (AgentStatus.SUSPENDED, AgentStatus.ACTIVE),
        (AgentStatus.ACTIVE, AgentStatus.REVOKED),
        (AgentStatus.SUSPENDED, AgentStatus.REVOKED),
    ],
)
def test_legal_transitions(current: AgentStatus, target: AgentStatus) -> None:
    require_transition(current, target)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (AgentStatus.REVOKED, AgentStatus.ACTIVE),
        (AgentStatus.REVOKED, AgentStatus.SUSPENDED),
        (AgentStatus.REVOKED, AgentStatus.REVOKED),
        (AgentStatus.ACTIVE, AgentStatus.ACTIVE),
        (AgentStatus.SUSPENDED, AgentStatus.SUSPENDED),
    ],
)
def test_revoked_is_terminal_and_self_transitions_are_not_transitions(
    current: AgentStatus, target: AgentStatus
) -> None:
    with pytest.raises(IllegalAgentTransitionError):
        require_transition(current, target)


def test_patch_with_current_values_changes_nothing() -> None:
    changes = compute_agent_changes(
        "bot", AgentStatus.ACTIVE, name="bot", status=AgentStatus.ACTIVE
    )
    assert changes.is_empty
    assert changes.as_audit_changes() == {}


def test_patch_records_old_and_new_values() -> None:
    changes = compute_agent_changes(
        "bot", AgentStatus.ACTIVE, name="Bot 2", status=AgentStatus.SUSPENDED
    )
    assert changes.new_name == "Bot 2"
    assert changes.new_status is AgentStatus.SUSPENDED
    assert changes.as_audit_changes() == {
        "name": ["bot", "Bot 2"],
        "status": ["ACTIVE", "SUSPENDED"],
    }


def test_patch_name_is_normalised_before_comparison() -> None:
    changes = compute_agent_changes(
        f"Caf{E_ACUTE}", AgentStatus.ACTIVE, name=f"Cafe{ACUTE}", status=None
    )
    assert changes.is_empty


def test_patch_cannot_revoke() -> None:
    with pytest.raises(IllegalAgentTransitionError):
        compute_agent_changes("bot", AgentStatus.ACTIVE, name=None, status=AgentStatus.REVOKED)


def test_patch_of_a_revoked_agent_is_rejected() -> None:
    with pytest.raises(IllegalAgentTransitionError):
        compute_agent_changes("bot", AgentStatus.REVOKED, name="other", status=None)


def test_empty_patch_is_rejected() -> None:
    with pytest.raises(ValueError, match="at least one"):
        compute_agent_changes("bot", AgentStatus.ACTIVE, name=None, status=None)
