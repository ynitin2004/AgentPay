from __future__ import annotations

import copy
import dataclasses
import json
import pickle

import pytest

from agentpay.domain.secret import REDACTED, Secret

RAW = "s3cr3t-value-9f8e7d6c5b4a"


@pytest.mark.parametrize(
    "render",
    [
        str,
        repr,
        format,
        lambda s: f"{s}",
        lambda s: f"{s!r}",
        lambda s: f"{s!s}",
        lambda s: f"{s:>40}",
        lambda s: "%s" % s,  # noqa: UP031 - the %-operator is what logging uses
        lambda s: "%r" % s,  # noqa: UP031
        lambda s: "{}".format(s),  # noqa: UP032
        lambda s: str([s, {"k": s}]),
    ],
)
def test_every_text_rendering_is_redacted(render: object) -> None:
    rendered = render(Secret(RAW))  # type: ignore[operator]

    assert RAW not in rendered
    assert REDACTED in rendered


def test_reveal_returns_the_wrapped_value() -> None:
    assert Secret(RAW).reveal() == RAW
    assert Secret(RAW.encode()).reveal() == RAW.encode()


@pytest.mark.parametrize("value", [None, 42, 1.5, ["x"], Secret("x")])
def test_only_str_or_bytes_can_be_wrapped(value: object) -> None:
    with pytest.raises(TypeError):
        Secret(value)  # type: ignore[arg-type]


def test_bytes_secrets_are_redacted_too() -> None:
    secret = Secret(RAW.encode())

    assert RAW not in str(secret) and RAW not in repr(secret) and RAW not in f"{secret}"


def test_matches_compares_in_constant_time_and_both_ways() -> None:
    secret = Secret(RAW)

    assert secret.matches(RAW)
    assert secret.matches(RAW.encode())
    assert secret.matches(Secret(RAW))
    assert Secret(RAW.encode()).matches(RAW)
    assert not secret.matches(RAW + "x")
    assert not secret.matches("")
    assert not secret.matches(Secret("other"))


def test_matches_rejects_a_non_text_candidate() -> None:
    with pytest.raises(TypeError):
        Secret(RAW).matches(42)  # type: ignore[arg-type]


def test_equality_operators_refuse_so_callers_use_matches() -> None:
    secret = Secret(RAW)

    with pytest.raises(TypeError, match="matches"):
        _ = secret == RAW
    with pytest.raises(TypeError, match="matches"):
        _ = secret != RAW
    with pytest.raises(TypeError, match="matches"):
        _ = secret == Secret(RAW)


def test_a_secret_is_unhashable() -> None:
    with pytest.raises(TypeError):
        hash(Secret(RAW))
    with pytest.raises(TypeError):
        {Secret(RAW)}


def test_a_secret_cannot_be_pickled() -> None:
    with pytest.raises(TypeError, match="pickle"):
        pickle.dumps(Secret(RAW))


def test_getstate_refuses_instead_of_returning_the_slot_value() -> None:
    # object.__getstate__ (Python 3.11+) would return (None, {"_value": raw}) for a slotted class.
    with pytest.raises(TypeError, match="pickle"):
        Secret(RAW).__getstate__()


def test_json_refuses_a_secret_and_a_str_default_yields_the_marker() -> None:
    with pytest.raises(TypeError):
        json.dumps({"k": Secret(RAW)})

    assert json.dumps({"k": Secret(RAW)}, default=str) == '{"k": "[REDACTED]"}'


def test_a_secret_is_immutable_and_has_no_instance_dict() -> None:
    secret = Secret(RAW)

    with pytest.raises(AttributeError):
        secret.extra = 1
    with pytest.raises(AttributeError):
        secret._value = "other"
    with pytest.raises(TypeError):
        vars(secret)
    assert secret.reveal() == RAW


def test_copying_keeps_the_same_secret() -> None:
    secret = Secret(RAW)

    assert copy.copy(secret).reveal() == RAW
    assert copy.deepcopy({"k": [secret]})["k"][0].reveal() == RAW


@dataclasses.dataclass(frozen=True)
class _Issued:
    credential_id: str
    raw: Secret


def test_a_dataclass_holding_a_secret_does_not_render_it() -> None:
    issued = _Issued(credential_id="c-1", raw=Secret(RAW))

    assert RAW not in repr(issued)
    assert RAW not in str(dataclasses.asdict(issued))
    assert dataclasses.asdict(issued)["raw"].reveal() == RAW


def test_an_exception_built_from_a_secret_does_not_carry_the_value() -> None:
    secret = Secret(RAW)

    error = ValueError(f"login failed with {secret}")

    assert RAW not in str(error)
    assert RAW not in repr(error)


def test_a_secret_has_no_length_or_iteration_that_would_leak_it() -> None:
    secret = Secret(RAW)

    with pytest.raises(TypeError):
        len(secret)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        iter(secret)  # type: ignore[call-overload]
