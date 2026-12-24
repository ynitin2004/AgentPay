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


def test_m5_accepts_exactly_the_purchase_and_execution_scopes() -> None:
    # API_SPEC §4.1; M5 adds the two execution scopes (DATA_MODEL §19.3, §19.20).
    assert {scope.value for scope in Scope} == {
        "purchase:create",
        "purchase:read",
        "execution:create",
        "execution:read",
    }
    assert MAX_SCOPES == 16


def test_execution_scopes_are_accepted_and_sorted_with_the_others() -> None:
    assert validate_scopes(
        ["purchase:read", "execution:read", "purchase:create", "execution:create"]
    ) == (
        Scope.EXECUTION_CREATE,
        Scope.EXECUTION_READ,
        Scope.PURCHASE_CREATE,
        Scope.PURCHASE_READ,
    )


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
        ["execution:delete"],
        ["Execution:Create"],
        ["execution:read", "execution:read"],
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


# Unicode 15.0 Default_Ignorable_Code_Point (DerivedCoreProperties.txt): the first and last code
# point of every range, plus U+2800 BRAILLE PATTERN BLANK. Several are not Cf (U+034F and the
# variation selectors are Mn, U+2065 and U+FFF0 are unassigned), so a category rule misses them.
BLANK_AT_EDGE = [
    0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180F, 0x200B, 0x200F,
    0x202A, 0x202E, 0x2060, 0x2064, 0x2065, 0x2066, 0x206F, 0x3164, 0xFE00, 0xFE0F, 0xFEFF,
    0xFFA0, 0xFFF0, 0xFFF8, 0x1BCA0, 0x1BCA3, 0x1D173, 0x1D17A, 0xE0000, 0xE0001, 0xE0020,
    0xE007F, 0xE0100, 0xE01EF, 0xE01F0, 0xE0FFF, 0x2800,
]  # fmt: skip


# Neither default-ignorable nor whitespace, but each renders blank (QA-M1-22-1): U+1D159
# MUSICAL SYMBOL NULL NOTEHEAD (So) and U+16FE4 KHITAN SMALL SCRIPT FILLER (Mn).
OTHER_BLANK = [0x1D159, 0x16FE4]

# User decision on M1-22-O2 (2026-12-17): these may end a name directly after a visible
# character, because there they change how that character renders (emoji presentation,
# ideographic variants, subdivision flags). Nowhere else at an edge.
TRAILING_MODIFIERS = [0xFE0E, 0xFE0F, 0xE0020, 0xE0041, 0xE007F, 0xE0100, 0xE01EF]
TRAILING_MODIFIER_SET = {0xFE0E, 0xFE0F, *range(0xE0020, 0xE0080), *range(0xE0100, 0xE01F0)}


@pytest.mark.parametrize("code_point", BLANK_AT_EDGE + OTHER_BLANK, ids=hex)
def test_default_ignorable_characters_and_braille_blank_are_rejected_at_either_edge(
    code_point: int,
) -> None:
    # QA-M1-04-4: each renders as nothing, so at an edge it is invisible padding that makes
    # "bot" and "bot<U+034F>" two distinct names that display the same.
    c = chr(code_point)
    values = [c + "bot", c + "bot" + c, c]
    if code_point not in TRAILING_MODIFIER_SET:
        values.append("bot" + c)
    for value in values:
        with pytest.raises(InvalidNameError):
            normalize_name(value)


@pytest.mark.parametrize(
    "name",
    [
        "Bot❤️",  # red heart, emoji presentation
        "Bot❤︎",  # text presentation
        "葛\U000e0100",  # ideographic variation sequence (Japanese names)
        "Team \U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f",  # flag
        "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f",
        "a\U000e01ef",
    ],
)
def test_a_name_may_end_in_variation_selectors_or_tags_after_a_visible_character(
    name: str,
) -> None:
    assert normalize_name(name) == name


@pytest.mark.parametrize("code_point", TRAILING_MODIFIERS, ids=hex)
def test_a_trailing_modifier_needs_a_visible_character_directly_before_it(
    code_point: int,
) -> None:
    c = chr(code_point)
    assert normalize_name("bot" + c) == "bot" + c
    for value in (
        c,
        c * 3,
        c + "bot",
        "bot " + c,  # after whitespace
        "bot​" + c,  # after a format character
        "bot⠀" + c,  # after a blank-rendering character
        "bot͏" + c,  # after another default-ignorable character
        "bot\U0001d159" + c,
        "⠀" + c,
    ):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


@pytest.mark.parametrize(
    "code_point", [0xFE00, 0xFE0D, 0x180B, 0x180F, 0xE0001, 0xE001F, 0xE0080, 0xE01F0], ids=hex
)
def test_other_ignorable_characters_still_cannot_end_a_name(code_point: int) -> None:
    # Only the decided set may trail; neighbours of its ranges stay edge-restricted.
    with pytest.raises(InvalidNameError):
        normalize_name("bot" + chr(code_point))
    with pytest.raises(InvalidNameError):
        normalize_name("bot️" + chr(code_point))


@pytest.mark.parametrize("code_point", OTHER_BLANK, ids=hex)
def test_a_name_of_other_blank_rendering_characters_is_rejected(code_point: int) -> None:
    c = chr(code_point)
    for value in (c, c * 3, c + "️", c + chr(0x2800)):
        with pytest.raises(InvalidNameError):
            normalize_name(value)
    assert normalize_name("a" + c + "b") == "a" + c + "b"


@pytest.mark.parametrize("code_point", BLANK_AT_EDGE, ids=hex)
def test_a_name_made_only_of_blank_rendering_characters_is_rejected(code_point: int) -> None:
    for value in (chr(code_point), chr(code_point) * 3, chr(code_point) + chr(0x2800)):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


@pytest.mark.parametrize("code_point", [0x034F, 0x180B, 0xFE0F, 0xE0100, 0x2800, 0x2060], ids=hex)
def test_default_ignorable_characters_and_braille_blank_are_allowed_inside(
    code_point: int,
) -> None:
    # Inner invisible characters stay allowed (API_SPEC §1.4): a variation selector or a
    # grapheme joiner inside an emoji or a script sequence is legitimate.
    name = "a" + chr(code_point) + "b"
    assert normalize_name(name) == name


def test_neighbours_of_the_default_ignorable_ranges_are_visible() -> None:
    # Guards the range bounds: the code point just outside each listed range is accepted alone.
    for code_point in (0x034E, 0x0350, 0x17B3, 0x17B6, 0x180A, 0x1810, 0x2801, 0x1BC9F):
        assert normalize_name(chr(code_point)) == chr(code_point)


def test_a_mark_after_a_visible_base_at_the_end_is_still_allowed() -> None:
    # Only default-ignorable marks are edge-restricted; an ordinary combining accent is not.
    assert normalize_name("bot" + ACUTE) == unicodedata.normalize("NFC", "bot" + ACUTE)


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


CREDENTIAL_SHAPED_NAMES = [
    "xagp_y",
    "AGP_",
    "aGp_",
    "agp_",
    "my agp_1234 bot",
    "agp_00000000-0000-0000-0000-000000000000_" + "A" * 43,
    # Compatibility look-alikes that NFKC folds to agp_ (full-width letters and low line,
    # the dashed and wavy low lines). Built from code points so the source shows no homoglyph.
    "".join(map(chr, (0xFF41, 0xFF47, 0xFF50, 0xFF3F))),
    "x" + "".join(map(chr, (0xFF21, 0xFF27, 0xFF30))) + "_y",
    "agp" + chr(0xFE4D),
    "agp" + chr(0xFE4F),
]


@pytest.mark.parametrize("value", CREDENTIAL_SHAPED_NAMES)
def test_a_name_containing_agp_underscore_in_any_case_is_rejected(value: str) -> None:
    # ADR-089 (QA-M1-O1): a credential stored in a name would be shown to every admin.
    with pytest.raises(InvalidNameError) as info:
        normalize_name(value)
    assert "agp" not in str(info.value).casefold()
    assert value not in str(info.value)


def test_the_credential_rule_runs_after_nfc_normalisation() -> None:
    # "a" + combining ring is not "agp_"; NFC keeps it a different letter, so it is accepted,
    # while a name whose NFC form contains agp_ is refused.
    assert (
        normalize_name("a\N{COMBINING RING ABOVE}gp_")
        == "\N{LATIN SMALL LETTER A WITH RING ABOVE}gp_"
    )
    with pytest.raises(InvalidNameError):
        normalize_name("x" + ACUTE + "agp_")


@pytest.mark.parametrize(
    "inserted",
    [0x00AD, 0x200D, 0x200B, 0x2060],
    ids=["soft-hyphen", "zwj", "zwsp", "word-joiner"],
)
def test_an_invisible_character_inside_the_credential_prefix_does_not_hide_it(
    inserted: int,
) -> None:
    # ADR-090 (QA-M2-13-O1): default-ignorable code points render as nothing, so a reader
    # still sees agp_ and the check removes them first.
    for value in ("ag" + chr(inserted) + "p_", "my agp" + chr(inserted) + "_key bot"):
        with pytest.raises(InvalidNameError) as info:
            normalize_name(value)
        assert "agp" not in str(info.value).casefold()


def test_removing_ignorables_for_the_prefix_check_does_not_change_the_stored_name() -> None:
    value = "ag" + chr(0x200D) + "p bot"
    assert normalize_name(value) == value


@pytest.mark.parametrize("value", ["agp", "agp-bot", "ag_p", "a gp_", "agp bot_", "agpx_"])
def test_names_near_agp_underscore_are_allowed(value: str) -> None:
    assert normalize_name(value) == value


def test_patch_rename_to_a_credential_shaped_name_is_rejected() -> None:
    with pytest.raises(InvalidNameError):
        compute_agent_changes("bot", AgentStatus.ACTIVE, name="AGP_", status=None)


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
