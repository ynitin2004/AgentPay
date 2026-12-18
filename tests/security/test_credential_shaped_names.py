"""QA attacks on ADR-089 (M2-13): spellings of ``agp_`` that a reader would take for the prefix.

The developer's unit tests cover letter case, full-width letters and U+FE4D-U+FE4F. These add
the other compatibility forms NFKC folds to ``a``, ``g``, ``p`` or ``_``. The refusal message
must never carry the name. Code points are written with ``chr`` so the source stays ASCII.
"""

from __future__ import annotations

import pytest

from agentpay.identity.names import InvalidNameError, normalize_name


def _text(*code_points: int) -> str:
    return "".join(map(chr, code_points))


_LOOK_ALIKES = {
    "modifier letters": _text(0x1D43, 0x1D4D, 0x1D56) + "_",
    "mathematical bold": _text(0x1D41A, 0x1D420, 0x1D429) + "_",
    "circled capital P": "ag" + _text(0x24C5) + "_",
    "vertical low line": "agp" + _text(0xFE33),
    "wavy low line": "agp" + _text(0xFE34),
    "combining mark after the prefix": "agp_" + _text(0x0301) + "x",
    "full-width low line, upper case": "xAGP" + _text(0xFF3F),
}


@pytest.mark.parametrize("name", list(_LOOK_ALIKES.values()), ids=list(_LOOK_ALIKES))
def test_a_compatibility_spelling_of_the_prefix_is_refused(name: str) -> None:
    marker = "Zq7marker"
    with pytest.raises(InvalidNameError) as caught:
        normalize_name(name + marker)
    message = str(caught.value)
    assert marker not in message
    assert name not in message
