"""``validate_note`` against the ``approvals_note_valid`` CHECK on real PostgreSQL (task M5-00a,
M4 security review L-1; API_SPEC §16.3, DATA_MODEL §18).

The database is the backstop for the note rules: a note the validator accepts but the CHECK
refuses would fail at insert as a ``500`` (and the failing statement can carry the note into a
log). These tests hold the validator to "accepted means storable":

- the code points the database's ``[[:cntrl:]]`` matches under the server's ``datctype`` are
  all refused by the validator as control characters (QA probed musl and glibc images of
  PostgreSQL 16.14: exactly Unicode ``Cc``); the validator also refuses five invisible
  controls on purpose, and nothing else beyond the database;
- every one-character note and every note ``a<c>b``, for every Unicode scalar value, that the
  validator accepts passes the CHECK expression read from the catalog, evaluated by the server;
- over HTTP, notes built from the range boundaries and a stride through every plane are either
  stored exactly as validated (``200``) or refused as ``422 validation_error``; never a ``500``.
"""

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import sql

from agentpay.domain.approval import InvalidNoteError, validate_note

from .test_admin_endpoints_http import engine, settings
from .test_approvals_api import World, world
from .test_create_purchase_request import problem

__all__ = ["engine", "settings", "world"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

CONTROL_DETAIL = "Must not contain control characters."
# Invisible line and format controls the validator refuses although the database accepts them
# (M5-00a, defensive); the only characters it may refuse beyond the database's [[:cntrl:]].
DEFENSIVE_CONTROLS = frozenset({0x2028, 0x2029, 0xFFF9, 0xFFFA, 0xFFFB})
CHUNK = 100_000


def _scalar_values() -> Iterator[str]:
    for code_point in range(1, 0x110000):
        if not 0xD800 <= code_point <= 0xDFFF:
            yield chr(code_point)


def _refused_as_control(char: str) -> bool:
    try:
        validate_note(f"a{char}b")
    except InvalidNoteError as error:
        return error.detail == CONTROL_DETAIL
    return False


def _check_expression(app: psycopg.Connection) -> str:
    row = app.execute(
        "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c"
        " JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace"
        " WHERE n.nspname = 'agentpay' AND t.relname = 'approvals'"
        " AND c.conname = 'approvals_note_valid'"
    ).fetchone()
    assert row is not None
    definition: str = row[0]
    assert definition.startswith("CHECK (") and definition.endswith(")"), definition
    # Placed into a query that also carries a bind parameter.
    assert "%" not in definition, definition
    return definition[len("CHECK (") : -1]


def _violations(app: psycopg.Connection, expression: str, notes: list[str]) -> list[str]:
    """The notes for which the CHECK expression is false (NULL passes, as in a CHECK)."""
    # The expression is read from the catalog, never from input.
    template = sql.SQL("SELECT note FROM unnest(%s::text[]) AS candidate(note) WHERE NOT ({})")
    query = template.format(sql.SQL(expression))
    found: list[str] = []
    for start in range(0, len(notes), CHUNK):
        rows = app.execute(query, (notes[start : start + CHUNK],)).fetchall()
        found.extend(row[0] for row in rows)
    return found


def test_every_character_the_database_calls_a_control_is_refused(app: psycopg.Connection) -> None:
    lc_ctype = app.execute(
        "SELECT datctype FROM pg_database WHERE datname = current_database()"
    ).fetchone()
    database_controls = {
        row[0]
        for row in app.execute(
            "SELECT cp FROM generate_series(1, 1114111) AS cp"
            " WHERE cp NOT BETWEEN 55296 AND 57343 AND chr(cp) ~ '[[:cntrl:]]'"
        ).fetchall()
    }
    refused = {ord(char) for char in _scalar_values() if _refused_as_control(char)}

    # The server does treat the C1 controls as [[:cntrl:]]; without this the comparison below
    # would hold vacuously against an ASCII-only (C) locale.
    assert {0x85, 0x9F}.issubset(database_controls), lc_ctype
    assert database_controls <= refused, (lc_ctype, sorted(database_controls - refused))
    assert refused - database_controls <= DEFENSIVE_CONTROLS, (
        lc_ctype,
        sorted(refused - database_controls),
    )


def test_every_note_the_validator_accepts_passes_the_database_check(
    app: psycopg.Connection,
) -> None:
    expression = _check_expression(app)
    accepted: set[str] = set()
    for char in _scalar_values():
        for note in (char, f"a{char}b"):
            try:
                stored = validate_note(note)
            except InvalidNoteError:
                continue
            assert stored is not None
            accepted.add(stored)
    # The probe is live: each of these is refused by the CHECK on this server.
    known_bad = ["a\x9fb", "a\x85b", "e\u0301", " a", "see agp_x"]
    assert sorted(_violations(app, expression, known_bad)) == sorted(known_bad)

    assert len(accepted) > 1_000_000
    assert _violations(app, expression, sorted(accepted)) == []


def _http_samples() -> list[tuple[int, str]]:
    boundaries = [
        0x1F, 0x20, 0x7E, 0x7F, 0x80, 0x85, 0x9F, 0xA0, 0xAD, 0x34F, 0x61C, 0x1680, 0x180E,
        0x2000, 0x200A, 0x200B, 0x200D, 0x2027, 0x2028, 0x2029, 0x202A, 0x202F, 0x205F,
        0x2060, 0x3000, 0xD7FF, 0xE000, 0xFEFF, 0xFFF8, 0xFFF9, 0xFFFA, 0xFFFB, 0xFFFC,
        0xFFFD, 0xFFFE, 0xFFFF, 0x10000, 0x1D159, 0xE0001, 0xE007F, 0xF0000, 0x10FFFF,
    ]  # fmt: skip
    stride = [cp for cp in range(0x41, 0x110000, 0x4321) if not 0xD800 <= cp <= 0xDFFF]
    samples: list[tuple[int, str]] = []
    for code_point in boundaries + stride:
        char = chr(code_point)
        samples.extend(((code_point, f"note {char} inside"), (code_point, char)))
    return samples


def test_notes_over_http_are_stored_as_validated_or_refused_as_422(world: World) -> None:
    pending = world.pending()["request_id"]
    stored = 0
    refused_inside: set[int] = set()
    for code_point, note in _http_samples():
        try:
            expected = validate_note(note)
        except InvalidNoteError:
            expected = None
        if expected is None:
            if len(note) > 1:
                refused_inside.add(code_point)
            for action in ("approve", "deny"):
                before = world.state()
                response = world.act(action, pending, key=f"r-{uuid.uuid4().hex}",
                                     body={"note": note})  # fmt: skip
                problem(response, 422, "validation_error")
                assert world.state() == before
            continue
        request_id = world.pending()["request_id"]
        response = world.act("deny", request_id, key=f"d-{uuid.uuid4().hex}", body={"note": note})
        assert response.status_code == 200, (hex(code_point), response.text)
        assert response.json()["approval"]["note"] == expected
        (row,) = world.rows(
            "SELECT note FROM agentpay.approvals WHERE purchase_request_id = %s",
            uuid.UUID(request_id),
        )
        assert row["note"] == expected
        stored += 1
    # Both branches ran: storable notes, and the five defensive refusals inside a note.
    assert stored > 100
    assert refused_inside >= DEFENSIVE_CONTROLS
    world.reconciled()
