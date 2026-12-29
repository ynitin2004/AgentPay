"""QA attack tests for the credential lifecycle (task M1-04), independent of the developer's tests.

Targets DATA_MODEL section 5 (format, keyed hash, verification, peppers), 7 (``last_used_at``,
re-hash), 8 (state machines), 9.2-9.6 (use cases) and 13, against in-memory fakes. The same
guarantees are checked against PostgreSQL in tests/integration/test_credentials_qa.py and under
concurrency in tests/concurrency/test_credentials_races.py.

Non-ASCII test characters are written as ``chr(0x...)`` so every code point is explicit.

Defects are strict xfails whose reason starts with ``DEFECT``: they fail the run (XPASS) as soon
as the defect is fixed, so the marker must then be removed.
"""

from __future__ import annotations

import base64
import dataclasses
import hmac
import json
import logging
import re
import threading
import time
import unicodedata
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from identity_fakes import IdentityStore

import agentpay.identity.credentials as credentials_module
from agentpay.application.authenticate_agent import AgentAuthenticationRejected, AuthenticateAgent
from agentpay.application.context import AdminContext
from agentpay.application.credential_issuance import prepare_credential
from agentpay.application.errors import (
    AgentNameConflictError,
    AgentNotFoundError,
    AgentRevokedError,
    AuthenticationUnavailableError,
    CredentialRotationConflictError,
)
from agentpay.application.get_agent import GetAgent
from agentpay.application.list_agents import ListAgents
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.update_agent import UpdateAgent
from agentpay.application.views import IssuedCredential
from agentpay.audit.actions import AuditAction
from agentpay.audit.records import Actor
from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import (
    CREDENTIAL_LENGTH,
    InvalidCredentialLifetimeError,
    MalformedCredentialError,
    RevocationReason,
    parse_agent_credential,
)
from agentpay.identity.names import InvalidNameError, normalize_name
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.rejections import AuthFailureReason
from agentpay.identity.scopes import InvalidScopesError, Scope
from agentpay.infrastructure.credential_keyring import (
    LOCAL_ONLY_PEPPER,
    CredentialPepperConfigurationError,
    PepperKeyring,
    credential_keyring_from_settings,
)
from agentpay.infrastructure.ids import UuidV7Generator, uuid7
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.settings import Settings
from agentpay.observability.logging import JsonFormatter

START = datetime(2026, 12, 17, 9, 30, 0, 123456, tzinfo=UTC)
PEPPER_1 = b"qa-unit-pepper-one-distinctive-0001"
PEPPER_2 = b"qa-unit-pepper-two-distinctive-0002"
DOCUMENTED_PATTERN = (
    r"agp_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}"
)
B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

CYRILLIC_A = chr(0x0430)
FULLWIDTH_LOW_LINE = chr(0xFF3F)
FULLWIDTH_SEVEN = chr(0xFF17)
ARABIC_INDIC_SEVEN = chr(0x0667)
ARABIC_INDIC_THREE = chr(0x0663)
FULLWIDTH_A = chr(0xFF21)
KELVIN = chr(0x212A)
NBSP = chr(0x00A0)
ZWSP = chr(0x200B)
BOM = chr(0xFEFF)
E_ACUTE = chr(0x00E9)
COMBINING_ACUTE = chr(0x0301)
LONE_SURROGATE = chr(0xD800)


class Clock:
    def __init__(self) -> None:
        self.current = START

    def now(self) -> datetime:
        return self.current


@dataclasses.dataclass
class World:
    store: IdentityStore
    clock: Clock
    register: RegisterAgent
    rotate: RotateCredential
    update: UpdateAgent
    revoke: RevokeAgent
    get: GetAgent
    list: ListAgents
    authenticate: AuthenticateAgent
    a: AdminContext
    b: AdminContext


def _world(keyring: PepperKeyring | None = None, store: IdentityStore | None = None) -> World:
    keyring = keyring or PepperKeyring("k1", Secret(PEPPER_1), {})
    store = store or IdentityStore()
    clock = Clock()
    ids = UuidV7Generator()
    secrets = TokenSecretGenerator()
    f = store.factory
    return World(
        store=store,
        clock=clock,
        register=RegisterAgent(f, clock, ids, secrets, keyring),
        rotate=RotateCredential(f, clock, ids, secrets, keyring),
        update=UpdateAgent(f, clock, ids),
        revoke=RevokeAgent(f, clock, ids),
        get=GetAgent(f, clock),
        list=ListAgents(f, clock),
        authenticate=AuthenticateAgent(f, clock, keyring),
        a=AdminContext(uuid.uuid4(), Actor.human(uuid.uuid4()), "qa-a"),
        b=AdminContext(uuid.uuid4(), Actor.human(uuid.uuid4()), "qa-b"),
    )


@pytest.fixture
def world() -> World:
    return _world()


def _register(
    w: World, name: str | None = None, ctx: AdminContext | None = None, days: int = 90
) -> IssuedCredential:
    return w.register(
        ctx or w.a,
        name=name or f"agent-{uuid.uuid4().hex[:8]}",
        scopes=["purchase:create"],
        credential_expires_in_days=days,
    )


def _raw(issued: IssuedCredential) -> str:
    value = issued.credential.reveal()
    assert isinstance(value, str)
    return value


def _secret_part(issued: IssuedCredential) -> str:
    return _raw(issued)[41:]


def _valid(credential_id: uuid.UUID | None = None, secret: str | None = None) -> str:
    return f"agp_{credential_id or uuid.uuid4()}_{secret or 'A' * 43}"


# ---- parsing attacks (section 5.1) ---------------------------------------------------------

_V = _valid(uuid.UUID("c7a91e02-4b6d-4e3f-9a58-1d2c3b4a5e6f"), "abcDEF123_-" * 3 + "abcDEFGHIJ")
assert len(_V) == CREDENTIAL_LENGTH


def _sub(index: int, character: str) -> str:
    return _V[:index] + character + _V[index + 1 :]


@pytest.mark.parametrize(
    "value",
    [
        "Agp_" + _V[4:],  # mixed-case prefix
        "agP_" + _V[4:],
        CYRILLIC_A + "gp_" + _V[4:],  # look-alike prefix
        "agp" + FULLWIDTH_LOW_LINE + _V[4:],  # look-alike first separator
        _sub(4, "C"),  # uppercase hex inside the ID
        _sub(5, CYRILLIC_A),
        _sub(5, FULLWIDTH_SEVEN),
        _sub(5, ARABIC_INDIC_SEVEN),
        _sub(5, "g"),  # not hex
        _sub(12, "_"),  # ID hyphen replaced by an underscore
        _sub(40, FULLWIDTH_LOW_LINE),  # look-alike second separator
        _sub(41, "+"),  # standard base64, not base64url
        _sub(60, "/"),
        _sub(83, "="),  # padding
        _sub(60, "="),
        _sub(60, "."),
        _sub(60, " "),
        _sub(60, chr(0)),
        _sub(83, chr(0)),
        _sub(83, "\t"),
        _sub(83, "\r"),
        _sub(83, NBSP),
        _sub(83, ZWSP),
        _sub(0, BOM),
        _sub(70, ARABIC_INDIC_THREE),
        _sub(70, FULLWIDTH_A),
        _sub(70, KELVIN),  # NFKC would fold it to K
        "agp__" + _V[4:83],  # extra underscore after the prefix, same length
        "agp_" + uuid.UUID(_V[4:40]).hex + "____" + _V[40:],  # unhyphenated ID, same length
        "agp_{" + _V[4:39] + "}" + _V[40:83],  # braces
        _V + "\n",
        "\n" + _V,
        _V[:-1],
        _V + "A",
        _V.upper(),
        _V.replace("agp_", "agp ", 1),
        "Bearer " + _V,
    ],
)
def test_parse_rejects_look_alikes_and_off_by_one_shapes(value: str) -> None:
    with pytest.raises(MalformedCredentialError):
        parse_agent_credential(Secret(value))


def test_a_secret_that_starts_with_an_underscore_is_not_a_doubled_separator() -> None:
    value = _V[:41] + "_" + _V[42:]
    parsed = parse_agent_credential(Secret(value))
    assert str(parsed.credential_id) == _V[4:40]
    assert parsed.secret.reveal() == value[41:]


def test_parse_rejects_a_huge_value_quickly() -> None:
    value = _V * 200_000  # about 16.8 MB
    started = time.perf_counter()
    with pytest.raises(MalformedCredentialError):
        parse_agent_credential(Secret(value))
    assert time.perf_counter() - started < 0.5


@settings(max_examples=400, deadline=None)
@given(st.text(max_size=120))
def test_parse_only_ever_raises_malformed_and_accepts_only_the_documented_pattern(
    value: str,
) -> None:
    try:
        parsed = parse_agent_credential(Secret(value))
    except MalformedCredentialError:
        assert re.fullmatch(DOCUMENTED_PATTERN, value, re.ASCII) is None
        return
    assert re.fullmatch(DOCUMENTED_PATTERN, value, re.ASCII) is not None
    assert str(parsed.credential_id) == value[4:40]


@settings(max_examples=300, deadline=None)
@given(st.from_regex(DOCUMENTED_PATTERN, fullmatch=True))
def test_every_documented_value_parses_at_fixed_offsets(value: str) -> None:
    parsed = parse_agent_credential(Secret(value))
    assert str(parsed.credential_id) == value[4:40]
    assert parsed.secret.reveal() == value[41:]


def test_secret_text_is_hashed_as_presented_not_base64_decoded(world: World) -> None:
    """Two secret strings that decode to the same 32 bytes must not both verify (5.1 step 3)."""
    issued = _register(world)
    raw = _raw(issued)
    sibling = B64URL[B64URL.index(raw[-1]) ^ 1]  # differs only in the 2 unused low bits
    altered = raw[:-1] + sibling
    assert base64.urlsafe_b64decode(raw[41:] + "=") == base64.urlsafe_b64decode(altered[41:] + "=")
    result = world.authenticate(Secret(altered))
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.SECRET_MISMATCH
    assert isinstance(world.authenticate(issued.credential), AgentPrincipal)


# ---- uniform work and constant-time comparison (section 5.3) -------------------------------


@pytest.fixture
def spies(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Any]]:
    calls: dict[str, list[Any]] = {"mac": [], "compare": []}
    real_mac = credentials_module.credential_mac
    real_compare = hmac.compare_digest

    def mac(key: Secret, credential_id: uuid.UUID, secret: Secret) -> bytes:
        calls["mac"].append((key.reveal(), credential_id))
        return real_mac(key, credential_id, secret)

    def compare(a: Any, b: Any) -> bool:
        calls["compare"].append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(credentials_module, "credential_mac", mac)
    # The module calls hmac.compare_digest by attribute, so patching the hmac module reaches it.
    monkeypatch.setattr(hmac, "compare_digest", compare)
    return calls


def test_unknown_id_computes_one_mac_with_the_current_key_and_compares_it(
    world: World, spies: dict[str, list[Any]]
) -> None:
    unknown = uuid.uuid4()
    result = world.authenticate(Secret(_valid(unknown)))
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.UNKNOWN_CREDENTIAL
    assert spies["mac"] == [(PEPPER_1, unknown)]
    assert len(spies["compare"]) == 1
    assert spies["compare"][0][1] == bytes(32)


def test_known_id_with_a_wrong_secret_does_the_same_work(
    world: World, spies: dict[str, list[Any]]
) -> None:
    issued = _register(world)
    spies["mac"].clear()
    spies["compare"].clear()
    credential_id = issued.agent.credential.credential_id
    result = world.authenticate(Secret(_valid(credential_id)))
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.SECRET_MISMATCH
    assert spies["mac"] == [(PEPPER_1, credential_id)]
    assert len(spies["compare"]) == 1


def test_a_correct_secret_is_accepted_through_compare_digest(
    world: World, spies: dict[str, list[Any]]
) -> None:
    issued = _register(world)
    spies["compare"].clear()
    stored = world.store.state.credentials[issued.agent.credential.credential_id]
    assert isinstance(world.authenticate(issued.credential), AgentPrincipal)
    assert [b for _, b in spies["compare"]] == [stored.credential_hash]


def test_malformed_value_opens_no_unit_of_work(world: World) -> None:
    before = world.store.units_opened
    world.authenticate(Secret("agp_x"))
    assert world.store.units_opened == before


# ---- secrets never reach logs, exceptions, repr, audit metadata ----------------------------


def _full_flow(w: World) -> tuple[list[str], list[Any]]:
    """Register, authenticate (ok and every rejection), rotate, update, revoke, and the failing
    calls. Returns the raw secrets seen and every object or exception the use cases produced."""
    seen: list[str] = []
    outputs: list[Any] = []
    first = _register(w, name="flow-agent")
    seen += [_raw(first), _secret_part(first)]
    outputs.append(first)
    outputs.append(w.authenticate(first.credential))
    outputs.append(w.authenticate(Secret(_valid(first.agent.credential.credential_id))))
    outputs.append(w.authenticate(Secret(_valid())))
    outputs.append(w.authenticate(Secret(_raw(first)[:-1])))
    second = w.rotate(
        w.a, first.agent.agent_id, replaces_credential_id=first.agent.credential.credential_id
    )
    seen += [_raw(second), _secret_part(second)]
    outputs.append(second)
    outputs.append(w.authenticate(first.credential))
    w.clock.current += timedelta(days=91)
    outputs.append(w.authenticate(second.credential))
    outputs.append(w.update(w.a, first.agent.agent_id, status=AgentStatus.SUSPENDED))
    outputs.append(w.revoke(w.a, first.agent.agent_id))
    outputs.append(w.authenticate(second.credential))
    attempts: list[Callable[[], object]] = [
        lambda: _register(w, name="FLOW-AGENT"),
        lambda: w.rotate(
            w.a, first.agent.agent_id, replaces_credential_id=first.agent.credential.credential_id
        ),
        lambda: w.update(w.a, first.agent.agent_id, name="x"),
    ]
    for attempt in attempts:
        with pytest.raises(Exception) as info:
            attempt()
        outputs.append(info.value)
    return seen, outputs


def test_no_secret_in_any_log_line_repr_exception_or_audit_metadata(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    seen, outputs = _full_flow(world)
    forbidden = [*seen, PEPPER_1.decode()]
    formatter = JsonFormatter()
    rendered = [formatter.format(r) for r in caplog.records]
    rendered += [repr(r.__dict__) for r in caplog.records]
    rendered += [repr(o) for o in outputs] + [str(o) for o in outputs]
    rendered.append(repr(world.store.state))
    rendered.append(json.dumps([dict(r.metadata) for r in world.store.state.audit], default=str))
    for text in rendered:
        for secret in forbidden:
            assert secret not in text


def test_audit_metadata_carries_no_hash_in_any_encoding(world: World) -> None:
    _full_flow(world)
    hashes = [c.credential_hash for c in world.store.state.credentials.values()]
    dump = json.dumps([dict(r.metadata) for r in world.store.state.audit], default=str)
    for digest in hashes:
        for form in (
            digest.hex(),
            base64.b64encode(digest).decode(),
            base64.urlsafe_b64encode(digest).decode().rstrip("="),
        ):
            assert form not in dump


def test_key_unavailable_logs_an_error_without_the_pepper_or_secret(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = IdentityStore()
    old = _world(PepperKeyring("k0", Secret(PEPPER_1), {}), store)
    issued = _register(old)
    new = _world(PepperKeyring("k1", Secret(PEPPER_2), {}), store)
    caplog.set_level(logging.DEBUG)
    before = store.commits
    with pytest.raises(AuthenticationUnavailableError) as info:
        new.authenticate(issued.credential)
    assert store.commits == before  # nothing written
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1
    line = JsonFormatter().format(errors[0])
    for forbidden in (PEPPER_1.decode(), PEPPER_2.decode(), _secret_part(issued)):
        assert forbidden not in line
        assert forbidden not in str(info.value) + repr(info.value)
    assert str(issued.agent.credential.credential_id) in line


def test_prepared_and_issued_values_render_redacted() -> None:
    keyring = PepperKeyring("k1", Secret(PEPPER_1), {})
    prepared = prepare_credential(
        UuidV7Generator(), TokenSecretGenerator(), keyring, now=START, lifetime_days=1
    )
    raw = prepared.presented.reveal()
    assert isinstance(raw, str)
    for text in (repr(prepared), str(prepared), f"{prepared}", repr(keyring)):
        assert raw[41:] not in text
        assert PEPPER_1.decode() not in text


# ---- pepper handling (sections 5.4, 13) ----------------------------------------------------


def _settings(**values: object) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[arg-type,call-arg]


def test_empty_pepper_environment_variable_stops_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER", "")
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER_ID", "local")
    with pytest.raises(CredentialPepperConfigurationError):
        credential_keyring_from_settings(_settings())


def test_both_missing_stops_startup_and_names_the_setting() -> None:
    with pytest.raises(CredentialPepperConfigurationError, match="AGENTPAY_CREDENTIAL_PEPPER"):
        credential_keyring_from_settings(_settings())


@pytest.mark.parametrize("environment", ["local", "test", "hosted"])
def test_missing_pepper_stops_startup_in_every_environment(environment: str) -> None:
    with pytest.raises(CredentialPepperConfigurationError):
        credential_keyring_from_settings(
            _settings(environment=environment, credential_pepper_id="k1")
        )


def test_hosted_minimum_is_counted_in_utf8_bytes() -> None:
    def build(pepper: str) -> PepperKeyring:
        return credential_keyring_from_settings(
            _settings(environment="hosted", credential_pepper=pepper, credential_pepper_id="k1")
        )

    assert build(E_ACUTE * 16).current()[1].reveal() == (E_ACUTE * 16).encode()  # 32 bytes
    with pytest.raises(CredentialPepperConfigurationError, match="32 bytes"):
        build(E_ACUTE * 15 + "x")  # 16 characters, 31 bytes


def test_hosted_refuses_the_local_literal_as_a_previous_pepper() -> None:
    with pytest.raises(CredentialPepperConfigurationError):
        credential_keyring_from_settings(
            _settings(
                environment="hosted",
                credential_pepper="A" * 43,
                credential_pepper_id="k2",
                credential_peppers_previous=f"k1:{LOCAL_ONLY_PEPPER}",
            )
        )


@pytest.mark.parametrize(
    "values",
    [
        {"environment": "hosted", "credential_pepper": "PEPPERVALUE-123"},
        {"environment": "hosted", "credential_pepper": "PEPPERVALUE-123   "},
        {"credential_peppers_previous": "PEPPERVALUE-123"},  # no colon: the entry is the pepper
        {"credential_peppers_previous": "k0:x,PEPPERVALUE-123"},
        {"credential_peppers_previous": "PEPPERVALUE-123:x"},  # pepper typed where the ID goes
        {"credential_peppers_previous": "k0:PEPPERVALUE-123,k0:other"},
        {"credential_peppers_previous": "k1:PEPPERVALUE-123"},  # repeats the current ID
        {"environment": "hosted", "credential_peppers_previous": "k0:PEPPERVALUE-123"},
    ],
)
def test_no_configuration_error_echoes_a_pepper(values: dict[str, object]) -> None:
    merged: dict[str, object] = {"credential_pepper": "B" * 43, "credential_pepper_id": "k1"}
    merged.update(values)
    with pytest.raises(CredentialPepperConfigurationError) as info:
        credential_keyring_from_settings(_settings(**merged))
    text = str(info.value) + repr(info.value) + repr(info.value.__cause__)
    assert "PEPPERVALUE" not in text


def test_settings_never_render_the_pepper() -> None:
    settings = _settings(
        credential_pepper="DISTINCT-PEPPER-1",
        credential_pepper_id="k1",
        credential_peppers_previous="k0:DISTINCT-PEPPER-0",
    )
    for text in (repr(settings), str(settings), settings.model_dump_json()):
        assert "DISTINCT-PEPPER" not in text


def test_keyring_lookups_are_exact() -> None:
    keyring = PepperKeyring("k1", Secret(PEPPER_1), {"k0": Secret(PEPPER_2)})
    assert keyring.get("k1") is not None
    for missing in ("", "K1", "k1 ", "k", "k2"):
        assert keyring.get(missing) is None
    with pytest.raises(ValueError):
        PepperKeyring("k1", Secret(PEPPER_1), {"k1": Secret(PEPPER_2)})


def _keyring(**values: object) -> PepperKeyring:
    merged: dict[str, object] = {"credential_pepper": "current", "credential_pepper_id": "k9"}
    merged.update(values)
    return credential_keyring_from_settings(_settings(**merged))


@pytest.mark.parametrize(
    ("previous", "expected"),
    [
        ("", {}),  # set but empty: none (observation closed)
        ("k1:a,\r\n k2:b", {"k1": b"a", "k2": b"b"}),  # line breaks before a key ID are layout
        ("k1:" + NBSP.join("ab"), {"k1": ("a" + NBSP + "b").encode()}),  # inner NBSP is kept
        ("k1::", {"k1": b":"}),  # first colon splits; the pepper may be a colon
        ("k1:a:b,k2:c", {"k1": b"a:b", "k2": b"c"}),
        ("k1:current", {"k1": b"current"}),  # same bytes as the current pepper, different ID
    ],
)
def test_previous_peppers_parse_to_exactly_these_keys(
    previous: str, expected: dict[str, bytes]
) -> None:
    keyring = _keyring(credential_peppers_previous=previous)
    assert keyring.current()[0] == "k9"
    for key_id, pepper in expected.items():
        loaded = keyring.get(key_id)
        assert loaded is not None and loaded.reveal() == pepper
    assert repr(keyring) == f"PepperKeyring(current='k9', loaded={sorted([*expected, 'k9'])!r})"


@pytest.mark.parametrize(
    "values",
    [
        {"credential_peppers_previous": "   "},  # whitespace only is not "empty"
        {"credential_peppers_previous": "\n"},
        {"credential_peppers_previous": "k1:a,"},  # trailing separator
        {"credential_peppers_previous": "k1 :a"},  # whitespace after a key ID
        {"credential_peppers_previous": "k1:a,K1:b"},  # key IDs are lowercase, not folded
        {"credential_peppers_previous": "k1:a,k1:a"},  # identical duplicate entry
        {"credential_peppers_previous": "k1:a" + NBSP},  # Unicode whitespace at a pepper's end
        {"credential_peppers_previous": "k1:a,b"},  # a comma inside a pepper splits it
        {"credential_pepper": NBSP + "current"},
        {"credential_pepper": "current" + chr(0x3000)},
        {"credential_pepper": "cur,rent"},
        {"credential_pepper_id": "k9\n"},
        {"credential_pepper_id": "k" + ARABIC_INDIC_THREE},  # ASCII digits only
        {"credential_pepper_id": "a" * 17},
        {"credential_pepper_id": "-k9"},
    ],
)
def test_pepper_setting_edge_cases_stop_startup(values: dict[str, object]) -> None:
    with pytest.raises(CredentialPepperConfigurationError):
        _keyring(**values)


def test_the_longest_key_id_is_accepted() -> None:
    assert _keyring(credential_pepper_id="a" * 16).current()[0] == "a" * 16


def _rotated_pepper_worlds() -> tuple[World, World]:
    store = IdentityStore()
    old = _world(PepperKeyring("k0", Secret(PEPPER_1), {}), store)
    new = _world(PepperKeyring("k1", Secret(PEPPER_2), {"k0": Secret(PEPPER_1)}), store)
    new.a = old.a
    new.b = old.b
    return old, new


def _hash_state(w: World, credential_id: uuid.UUID) -> tuple[str, bytes]:
    row = w.store.state.credentials[credential_id]
    return row.hash_key_id, row.credential_hash


def test_a_wrong_secret_under_a_previous_pepper_is_never_rehashed() -> None:
    old, new = _rotated_pepper_worlds()
    issued = _register(old)
    credential_id = issued.agent.credential.credential_id
    before = _hash_state(old, credential_id)
    result = new.authenticate(Secret(_valid(credential_id)))
    assert isinstance(result, AgentAuthenticationRejected)
    assert _hash_state(new, credential_id) == before


@pytest.mark.parametrize("state", ["revoked", "expired"])
def test_a_rejected_correct_secret_under_a_previous_pepper_is_never_rehashed(state: str) -> None:
    old, new = _rotated_pepper_worlds()
    issued = _register(old, days=1)
    credential_id = issued.agent.credential.credential_id
    if state == "revoked":
        old.revoke(old.a, issued.agent.agent_id)
    else:
        new.clock.current += timedelta(days=1)
    before = _hash_state(new, credential_id)
    result = new.authenticate(issued.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason.possession_proven
    assert _hash_state(new, credential_id) == before
    assert new.store.state.credentials[credential_id].last_used_at is None


def test_after_rehash_only_the_current_pepper_is_needed() -> None:
    old, new = _rotated_pepper_worlds()
    issued = _register(old)
    assert isinstance(new.authenticate(issued.credential), AgentPrincipal)
    retired = _world(PepperKeyring("k1", Secret(PEPPER_2), {}), new.store)
    assert isinstance(retired.authenticate(issued.credential), AgentPrincipal)
    only_old = _world(PepperKeyring("k0", Secret(PEPPER_1), {}), new.store)
    with pytest.raises(AuthenticationUnavailableError):
        only_old.authenticate(issued.credential)


# ---- UUIDv7 (ADR-062) ----------------------------------------------------------------------


def test_uuid7_bits_and_embedded_time_from_the_real_clock() -> None:
    generator = UuidV7Generator()
    before = time.time_ns() // 1_000_000
    ids = [generator.new_id() for _ in range(5000)]
    after = time.time_ns() // 1_000_000
    for value in ids:
        assert value.version == 7
        assert value.variant == uuid.RFC_4122
        assert before <= value.int >> 80 <= after
    assert len(set(ids)) == len(ids)


@pytest.mark.parametrize("ms", [0, 1, (1 << 48) - 1])
def test_uuid7_extreme_timestamps_keep_version_and_variant(ms: int) -> None:
    value = uuid7(ms)
    assert (value.version, value.variant, value.int >> 80) == (7, uuid.RFC_4122, ms)


def test_uuid7_random_fields_vary_within_one_millisecond() -> None:
    ids = [uuid7(123) for _ in range(2000)]
    rand_a = {(v.int >> 64) & 0xFFF for v in ids}
    rand_b = {v.int & ((1 << 62) - 1) for v in ids}
    assert len(rand_a) > 1000
    assert len(rand_b) == len(ids)


def test_uuid7_order_follows_the_clock_across_milliseconds() -> None:
    clock = iter(range(1_000, 3_000))
    generator = UuidV7Generator(time_ms=lambda: next(clock))
    ids = [generator.new_id() for _ in range(2_000)]
    assert ids == sorted(ids)


def test_uuid7_is_unique_under_concurrency() -> None:
    generator = UuidV7Generator()
    results: list[list[uuid.UUID]] = [[] for _ in range(16)]
    barrier = threading.Barrier(16)

    def run(slot: int) -> None:
        barrier.wait()
        results[slot] = [generator.new_id() for _ in range(5_000)]

    threads = [threading.Thread(target=run, args=(i,)) for i in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    flat = [value for chunk in results for value in chunk]
    assert len(flat) == 80_000
    assert len(set(flat)) == 80_000


# ---- names (section 1, API_SPEC 1.4) -------------------------------------------------------

EDGE_CODE_POINTS = [
    0x200B, 0xFEFF, 0x2060, 0x00AD, 0x180E, 0x061C, 0x200E, 0x200F, 0x202E, 0xE0001,
    0x3000, 0x1680, 0x2028, 0x2029, 0x00A0, 0x202F, 0x205F, 0x0085, 0x0009, 0x000B,
]  # fmt: skip


@pytest.mark.parametrize("code_point", EDGE_CODE_POINTS, ids=hex)
def test_invisible_or_space_characters_at_either_edge_are_rejected(code_point: int) -> None:
    for value in (chr(code_point) + "bot", "bot" + chr(code_point)):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


@pytest.mark.parametrize("code_point", [0x00, 0x07, 0x7F, 0x80, 0x9F], ids=hex)
def test_control_characters_anywhere_are_rejected(code_point: int) -> None:
    with pytest.raises(InvalidNameError):
        normalize_name("a" + chr(code_point) + "b")


@pytest.mark.parametrize("code_point", [0xD800, 0xDBFF, 0xDC00, 0xDFFF], ids=hex)
def test_lone_surrogates_are_rejected(code_point: int) -> None:
    """QA-M1-04-2 (fixed): a lone surrogate cannot be encoded as UTF-8, so it must never pass."""
    for value in ("bot" + chr(code_point) + "x", chr(code_point), "bot" + chr(code_point)):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


# Unicode Bidi_Control (PropList.txt) and the four Hangul fillers. Each is checked at the start,
# inside, and at the end, alone and in a pair, since the fix rejects them anywhere.
BIDI_CONTROLS = [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
HANGUL_FILLERS = [0x115F, 0x1160, 0x3164, 0xFFA0]


@pytest.mark.parametrize("code_point", BIDI_CONTROLS + HANGUL_FILLERS, ids=hex)
def test_bidi_controls_and_hangul_fillers_are_rejected_in_any_position(code_point: int) -> None:
    c = chr(code_point)
    for value in (c, c + c, "ab" + c + "cd", "x" + c, c + "x", "pay" + c + "pal" + c):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


def test_a_name_that_only_becomes_bad_after_nfc_is_judged_after_nfc() -> None:
    # The checks run on the normalised value: an NFC-stable bidi control stays rejected, and
    # a decomposed letter that composes stays accepted.
    assert normalize_name("e" + COMBINING_ACUTE + "-bot") == E_ACUTE + "-bot"
    with pytest.raises(InvalidNameError):
        normalize_name("e" + COMBINING_ACUTE + chr(0x202E) + "bot")


# Unicode Default_Ignorable_Code_Point characters (DerivedCoreProperties.txt) that are not Cf
# and not in the lists above, plus U+2800 BRAILLE PATTERN BLANK (So). Each renders as nothing,
# so a name made only of them displays blank, and one at an edge is the invisible-padding the
# edge rule exists to stop. The rule covers only Zs/Zl/Zp/Cf and the two lists above.
BLANK_RENDERING = [0x034F, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0xFE0F, 0xFE00,
                   0x2065, 0xFFF0, 0xE0100, 0x2800]  # fmt: skip


# QA-M1-04-4, fixed in M1-22: these were accepted before.
@pytest.mark.parametrize("code_point", BLANK_RENDERING, ids=hex)
def test_a_name_that_renders_blank_is_rejected(code_point: int) -> None:
    for value in (chr(code_point), chr(code_point) * 3):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


# Default_Ignorable_Code_Point from DerivedCoreProperties.txt, Unicode 15.0.0 (the version of
# Python 3.12's unicodedata), transcribed independently of agentpay.identity.names so a gap or a
# typo in the production table shows up here. M1-22 review.
DEFAULT_IGNORABLE_15_0 = [
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180D), (0x180E, 0x180E), (0x180F, 0x180F),
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2065, 0x2065),
    (0x2066, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
    (0xE0000, 0xE0000), (0xE0001, 0xE0001), (0xE0002, 0xE001F), (0xE0020, 0xE007F),
    (0xE0080, 0xE00FF), (0xE0100, 0xE01EF), (0xE01F0, 0xE0FFF),
]  # fmt: skip


def test_the_python_unicode_version_is_the_one_the_ignorable_table_was_taken_from() -> None:
    # A new Python with a newer unicodedata may add Default_Ignorable code points; the table in
    # names.py (and the one above) must then be refreshed, and this test says so.
    assert unicodedata.unidata_version == "15.0.0"


# User decision on M1-22-O2 (M1-23, API_SPEC §1.4): these may end a name directly after a
# visible character (an emoji presentation selector, an ideographic variation sequence, a
# subdivision-flag tag sequence). Transcribed from the decision, not from names.py.
TRAILING_MODIFIERS = [*range(0xFE0E, 0xFE10), *range(0xE0020, 0xE0080), *range(0xE0100, 0xE01F0)]


def test_every_default_ignorable_code_point_is_rejected_at_either_edge() -> None:
    """At the start every one is refused; at the end every one except the trailing modifiers
    the user allowed after a visible character."""
    allowed_at_end = set(TRAILING_MODIFIERS)
    accepted = [
        hex(code_point)
        for first, last in DEFAULT_IGNORABLE_15_0
        for code_point in range(first, last + 1)
        for value in (
            [chr(code_point) + "x"]
            + ([] if code_point in allowed_at_end else ["x" + chr(code_point)])
        )
        if _accepted(value)
    ]
    assert accepted == []


@pytest.mark.parametrize("code_point", TRAILING_MODIFIERS, ids=hex)
def test_a_trailing_modifier_is_allowed_only_directly_after_a_visible_character(
    code_point: int,
) -> None:
    c = chr(code_point)
    assert normalize_name("x" + c) == "x" + c
    assert normalize_name("Bot" + chr(0x2764) + c + c) == "Bot" + chr(0x2764) + c + c
    refused = [
        c,  # the whole name
        c * 3,
        c + "x",  # at the start
        c + c + "x",
        "x " + c,  # after whitespace
        "x" + chr(0x200B) + c,  # after an invisible character
        "x" + chr(0x2800) + c,  # after a blank-rendering character
        "x" + chr(0xFE00) + c,  # after a selector outside the allowed set
    ]
    assert [ascii(v) for v in refused if _accepted(v)] == []


@pytest.mark.parametrize("code_point", [0xFE00, 0xFE0D, 0x180B, 0x180F, 0xE0001, 0xE0080], ids=hex)
def test_other_selectors_and_tag_block_code_points_stay_refused_at_the_end(
    code_point: int,
) -> None:
    with pytest.raises(InvalidNameError):
        normalize_name("x" + chr(code_point))


def test_a_default_ignorable_code_point_inside_a_name_is_still_allowed() -> None:
    # The rule is about the edges; an emoji ZWJ sequence or a variation selector in the middle
    # of a name stays valid.
    for code_point in (0x200D, 0xFE0F, 0x034F, 0xE0100, 0x2800):
        assert normalize_name("a" + chr(code_point) + "b") == "a" + chr(code_point) + "b"


# QA-M1-22-1, fixed in M1-23: U+1D159 and U+16FE4 render blank and were accepted as a name.
@pytest.mark.parametrize("code_point", [0x1D159, 0x16FE4], ids=hex)
def test_a_name_of_other_blank_rendering_characters_is_rejected(code_point: int) -> None:
    for value in (chr(code_point), chr(code_point) * 3):
        with pytest.raises(InvalidNameError):
            normalize_name(value)


def _accepted(value: str) -> bool:
    try:
        normalize_name(value)
    except InvalidNameError:
        return False
    return True


def test_canonically_equivalent_names_collide_after_nfc(world: World) -> None:
    _register(world, name="Caf" + E_ACUTE + "-bot")
    with pytest.raises(AgentNameConflictError):
        _register(world, name="CAFE" + COMBINING_ACUTE + "-BOT")
    _register(world, name="kelvin")
    with pytest.raises(AgentNameConflictError):
        _register(world, name=KELVIN + "ELVIN")  # NFC maps the Kelvin sign to K


def test_a_revoked_agents_name_stays_taken_in_any_case(world: World) -> None:
    issued = _register(world, name="Retired-Bot")
    world.revoke(world.a, issued.agent.agent_id)
    with pytest.raises(AgentNameConflictError):
        _register(world, name="retired-bot")
    other = _register(world)
    with pytest.raises(AgentNameConflictError):
        world.update(world.a, other.agent.agent_id, name="RETIRED-BOT")
    _register(world, name="retired-bot", ctx=world.b)  # another tenant may use it


def test_renaming_to_a_case_variant_of_its_own_name_is_allowed(world: World) -> None:
    issued = _register(world, name="mybot")
    view = world.update(world.a, issued.agent.agent_id, name="MyBot")
    assert view.name == "MyBot"
    assert world.store.state.audit[-1].metadata == {"changes": {"name": ["mybot", "MyBot"]}}


def test_name_length_boundaries_after_normalisation() -> None:
    assert normalize_name(("e" + COMBINING_ACUTE) * 100) == E_ACUTE * 100
    with pytest.raises(InvalidNameError):
        normalize_name(("e" + COMBINING_ACUTE) * 101)
    with pytest.raises(InvalidNameError):
        normalize_name("")


# ---- lifetime (section 13) -----------------------------------------------------------------


@pytest.mark.parametrize("days", [0, 366, -1, True, 1.5, "1", None, 10**18])
def test_bad_lifetimes_are_rejected_before_any_unit_of_work(world: World, days: Any) -> None:
    issued = _register(world)
    opened = world.store.units_opened
    with pytest.raises(InvalidCredentialLifetimeError):
        world.register(world.a, name="x", scopes=[], credential_expires_in_days=days)
    with pytest.raises(InvalidCredentialLifetimeError):
        world.rotate(
            world.a,
            issued.agent.agent_id,
            replaces_credential_id=issued.agent.credential.credential_id,
            credential_expires_in_days=days,
        )
    assert world.store.units_opened == opened


@pytest.mark.parametrize("days", [1, 365])
def test_lifetime_bounds_are_accepted_and_exact(world: World, days: int) -> None:
    issued = _register(world, days=days)
    assert issued.agent.credential.expires_at - START == timedelta(hours=24 * days)


def test_bad_scopes_on_rotation_change_nothing(world: World) -> None:
    issued = _register(world)
    opened = world.store.units_opened
    for scopes in (["purchase:create", "purchase:create"], ["execution:delete"], ["PURCHASE:READ"]):
        with pytest.raises(InvalidScopesError):
            world.rotate(
                world.a,
                issued.agent.agent_id,
                replaces_credential_id=issued.agent.credential.credential_id,
                scopes=scopes,
            )
    assert world.store.units_opened == opened


def test_rotation_with_an_empty_scope_list_issues_no_scopes(world: World) -> None:
    issued = _register(world)
    rotated = world.rotate(
        world.a,
        issued.agent.agent_id,
        replaces_credential_id=issued.agent.credential.credential_id,
        scopes=[],
    )
    assert rotated.agent.credential.scopes == ()


# ---- revoke (section 9.5) ------------------------------------------------------------------


def test_revoke_of_a_suspended_agent(world: World) -> None:
    issued = _register(world)
    world.update(world.a, issued.agent.agent_id, status=AgentStatus.SUSPENDED)
    view = world.revoke(world.a, issued.agent.agent_id)
    assert view.status is AgentStatus.REVOKED


def test_revoke_after_rotation_leaves_the_rotated_row_untouched(world: World) -> None:
    issued = _register(world)
    world.clock.current += timedelta(seconds=5)
    rotated = world.rotate(
        world.a, issued.agent.agent_id, replaces_credential_id=issued.agent.credential.credential_id
    )
    rotated_at = world.clock.current
    world.clock.current += timedelta(seconds=5)
    world.revoke(world.a, issued.agent.agent_id)
    old = world.store.state.credentials[issued.agent.credential.credential_id]
    assert (old.revocation_reason, old.revoked_at) == (RevocationReason.ROTATED, rotated_at)
    last = world.store.state.audit[-1]
    assert last.action is AuditAction.AGENT_REVOKED
    new_id = str(rotated.agent.credential.credential_id)
    assert last.metadata == {"revoked_credential_ids": [new_id]}


def test_a_second_revoke_changes_nothing_at_all(world: World) -> None:
    issued = _register(world)
    first = world.revoke(world.a, issued.agent.agent_id)
    snapshot = repr(world.store.state)
    audit_count = len(world.store.state.audit)
    world.clock.current += timedelta(hours=1)
    second = world.revoke(world.a, issued.agent.agent_id)
    assert repr(world.store.state) == snapshot
    assert len(world.store.state.audit) == audit_count
    assert (second.updated_at, second.revoked_at) == (first.updated_at, first.revoked_at)


def test_revoked_agent_cannot_be_rotated_or_updated(world: World) -> None:
    issued = _register(world)
    world.revoke(world.a, issued.agent.agent_id)
    with pytest.raises(AgentRevokedError):
        world.rotate(
            world.a,
            issued.agent.agent_id,
            replaces_credential_id=issued.agent.credential.credential_id,
        )
    with pytest.raises(AgentRevokedError):
        world.update(world.a, issued.agent.agent_id, status=AgentStatus.ACTIVE)


def test_suspended_agent_can_be_rotated(world: World) -> None:
    issued = _register(world)
    world.update(world.a, issued.agent.agent_id, status=AgentStatus.SUSPENDED)
    rotated = world.rotate(
        world.a, issued.agent.agent_id, replaces_credential_id=issued.agent.credential.credential_id
    )
    principal = world.authenticate(rotated.credential)
    assert isinstance(principal, AgentPrincipal)
    assert principal.agent_status is AgentStatus.SUSPENDED


# ---- cross-tenant through every use case ---------------------------------------------------


def test_every_use_case_treats_another_tenants_agent_as_absent(world: World) -> None:
    mine = _register(world, ctx=world.a)
    theirs = _register(world, ctx=world.b)
    snapshot = repr(world.store.state)
    agent_id = mine.agent.agent_id
    credential_id = mine.agent.credential.credential_id
    attempts: list[Callable[[], object]] = [
        lambda: world.get(world.b.tenant_id, agent_id),
        lambda: world.update(world.b, agent_id, name="stolen"),
        lambda: world.update(world.b, agent_id, status=AgentStatus.SUSPENDED),
        lambda: world.revoke(world.b, agent_id),
        lambda: world.rotate(world.b, agent_id, replaces_credential_id=credential_id),
    ]
    for attempt in attempts:
        with pytest.raises(AgentNotFoundError):
            attempt()
    # Naming another tenant's credential while rotating one's own agent is a conflict, never a
    # rotation of the other tenant's credential.
    with pytest.raises(CredentialRotationConflictError):
        world.rotate(world.b, theirs.agent.agent_id, replaces_credential_id=credential_id)
    assert repr(world.store.state) == snapshot
    listed = world.list(world.b.tenant_id)
    assert [v.agent_id for v in listed.items] == [theirs.agent.agent_id]
    # A position taken from tenant A's listing still returns only tenant B's rows.
    position = (mine.agent.created_at + timedelta(days=1), agent_id)
    page = world.list(world.b.tenant_id, after=position)
    assert {v.tenant_id for v in page.items} <= {world.b.tenant_id}


# ---- AuthenticateAgent decisions (sections 5.3, 7.1, 8.2) ----------------------------------


def test_expiry_instant_boundary(world: World) -> None:
    issued = _register(world, days=1)
    expires_at = issued.agent.credential.expires_at
    world.clock.current = expires_at - timedelta(microseconds=1)
    assert isinstance(world.authenticate(issued.credential), AgentPrincipal)
    world.clock.current = expires_at
    result = world.authenticate(issued.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.CREDENTIAL_EXPIRED
    assert result.tenant_id == world.a.tenant_id


def test_rotated_and_expired_reports_rotation(world: World) -> None:
    issued = _register(world, days=1)
    world.rotate(
        world.a, issued.agent.agent_id, replaces_credential_id=issued.agent.credential.credential_id
    )
    world.clock.current += timedelta(days=2)
    result = world.authenticate(issued.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.CREDENTIAL_ROTATED


def test_agent_revoked_rejection_is_attributed_to_the_tenant(world: World) -> None:
    issued = _register(world)
    world.revoke(world.a, issued.agent.agent_id)
    result = world.authenticate(issued.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert (result.reason, result.tenant_id, result.agent_id) == (
        AuthFailureReason.AGENT_REVOKED,
        world.a.tenant_id,
        issued.agent.agent_id,
    )
    assert result.reason.problem_code == "credential_revoked"


def _last_used(w: World, issued: IssuedCredential) -> datetime | None:
    return w.store.state.credentials[issued.agent.credential.credential_id].last_used_at


def test_last_used_never_moves_backwards_and_respects_the_exact_interval(world: World) -> None:
    issued = _register(world)
    world.authenticate(issued.credential)
    assert _last_used(world, issued) == START
    world.clock.current = START - timedelta(minutes=10)  # clock stepped back
    assert isinstance(world.authenticate(issued.credential), AgentPrincipal)
    assert _last_used(world, issued) == START
    world.clock.current = START + timedelta(seconds=60)  # exactly the interval: no write
    world.authenticate(issued.credential)
    assert _last_used(world, issued) == START
    world.clock.current = START + timedelta(seconds=60, microseconds=1)
    world.authenticate(issued.credential)
    assert _last_used(world, issued) == world.clock.current


def test_rejections_never_stamp_last_used(world: World) -> None:
    issued = _register(world, days=1)
    world.authenticate(Secret(_valid(issued.agent.credential.credential_id)))
    world.clock.current += timedelta(days=1)
    world.authenticate(issued.credential)
    assert _last_used(world, issued) is None


def test_principal_tenant_and_agent_come_only_from_the_stored_row(world: World) -> None:
    issued = _register(world, ctx=world.b)
    principal = world.authenticate(issued.credential)
    assert isinstance(principal, AgentPrincipal)
    assert (principal.tenant_id, principal.agent_id, principal.scopes) == (
        world.b.tenant_id,
        issued.agent.agent_id,
        (Scope.PURCHASE_CREATE,),
    )


# ---- startup (M1-04 criterion 3, ADR-060, FAILURE_MATRIX F-30) -----------------------------


@pytest.fixture
def _no_pepper_in_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in (
        "AGENTPAY_CREDENTIAL_PEPPER",
        "AGENTPAY_CREDENTIAL_PEPPER_ID",
        "AGENTPAY_CREDENTIAL_PEPPERS_PREVIOUS",
    ):
        monkeypatch.delenv(name, raising=False)
    yield


@pytest.mark.usefixtures("_no_pepper_in_environment")
def test_the_api_process_refuses_to_start_without_a_pepper() -> None:
    """QA-M1-04-1, fixed in M1-05. The control builds the same app with the pepper, so the
    refusal is caused by the missing pepper and nothing else."""
    from agentpay.infrastructure.settings import LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY
    from apps.api.main import build_app

    database = {
        "postgres_app_password": "agentpay-local-only",
        # M5 (ADR-124): the API also refuses to start without a grant hash key.
        "grant_hash_key": "agentpay-local-only",
        "grant_hash_key_id": "local",
        # M8 (ADR-179): and without a webhook encryption key.
        "webhook_encryption_key": LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
        "webhook_encryption_key_id": "local",
    }
    with pytest.raises(CredentialPepperConfigurationError, match="AGENTPAY_CREDENTIAL_PEPPER"):
        build_app(_settings(environment="test", **database))
    build_app(
        _settings(
            environment="test",
            credential_pepper="qa-startup-pepper",
            credential_pepper_id="qa",
            **database,
        )
    )
