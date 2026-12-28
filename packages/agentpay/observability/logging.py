"""JSON log lines on stdout, one object per line, with secrets redacted.

**Redaction is a safety net, not the control.** Code must carry raw credentials, grants,
peppers and passwords as ``agentpay.domain.secret.Secret`` (or pydantic ``SecretStr`` in
settings) and must not put secrets in log fields, messages, or exception text. The rules below
catch mistakes; they cannot recognise every secret, and a secret that matches none of them is
logged.

What is redacted, and where:

- ``extra=`` fields, walked at any depth by rules 1-5.
- The formatted record message, and the exception text including the whole traceback and any
  chained exceptions, by the free-text rule 5.
- Any value that cannot be serialised as JSON is turned into ``str()`` and scrubbed by rule 5.

1. **Values that are secrets by type.** A ``Secret``, or any object whose type has a
   ``get_secret_value`` method (pydantic ``SecretStr`` / ``SecretBytes``), becomes
   ``[REDACTED]`` wherever it appears, under any key, at any depth.

2. **Normalise the key** to ``snake_case``: camelCase, PascalCase and acronyms are split
   (``privateKey`` -> ``private_key``, ``APIKey`` -> ``api_key``, ``JWTToken`` -> ``jwt_token``,
   ``grantIDs`` -> ``grant_ids``), then lower-cased, and every run of characters other than
   ``a-z0-9`` becomes one ``_`` (``X-Api-Key`` -> ``x_api_key``). An all-caps or all-lower run
   stays one segment (``PGPASSWORD`` -> ``pgpassword``, ``accesstoken``). *Segments* are the
   parts between ``_``; the *compact* form is the key with ``_`` removed. Trailing digits are
   ignored when a segment is compared (``token2`` is read as ``token``, ``pw2`` as ``pw``).

3. **Sensitive name.** A key is sensitive if any of these hold:

   a. the compact form contains a fragment in ``_SENSITIVE_FRAGMENTS`` (``password``,
      ``secret``, ``credential``, ``grant``, ``session``, ``cookie``, ``signature``, ``apikey``,
      ``privatekey``, ``hmackey``, ``databaseurl``, ``mfacode``, and the abbreviations
      ``privkey``, ``sshkey``, ``rsakey``, ``dsakey``, ``pgpkey``, ``gpgkey``, ``connstr``,
      ``conninfo``, ...). These are long enough that a substring match does not hit innocent
      words;
   b. a segment *ends with* a word in ``_SENSITIVE_SEGMENT_ENDINGS`` (``auth``,
      ``authorization``, ``authentication``, ``token``, ``tokens``, ``otp``, ``nonce``,
      ``dsn``): ``x_auth``, ``oauth``, ``accesstoken``, ``totp``, ``token2`` match; ``author``,
      ``authority``, ``authorized`` and ``tokenizer`` do not;
   c. a segment equals a short word in ``_SENSITIVE_SEGMENTS`` (``pass``, ``pw``, ``pin``,
      ``sig``, ``pem``, ``cred``, ``creds``): ``db_pass``, ``pass1``, ``key_pem`` match;
      ``bypass_cache``, ``pinned`` and ``credit_limit`` do not;
   d. the whole key is ``key`` (or ``key`` plus digits). Other ``*_key`` names are not secret
      by themselves (``idempotency_key``); the secret ones are fragments in (a).

4. **Decision** for a field, first match wins:

   a. *LLM usage counters* (``_TOKEN_COUNT_KEYS``: ``prompt_tokens``, ``completion_tokens``,
      ``total_tokens``, ``input_tokens``, ``output_tokens``, ``max_tokens``) are kept.
   b. *Identifiers.* A key ending in ``grant_id`` or ``credential_id`` (``grant_id``,
      ``purchase_grant_id``) whose leading segments are not themselves sensitive is kept only
      if the value is a ``uuid.UUID`` or a string in the canonical hyphenated 8-4-4-4-12 hex
      form (either case, nothing around it). ``grant_ids`` / ``credential_ids`` are kept only
      if the value is a list or tuple whose every element is such a UUID. Anything else is
      redacted, so a 32-hex secret, a braced or ``urn:uuid:`` form, or a raw grant under an
      ID-looking key does not leak. ``session_id`` and every other ``*_id`` with a sensitive
      name are redacted: session identifiers are bearer secrets, and a name like ``token_id``
      is too easily given the token itself.
   c. *Describes a secret without holding it.* A sensitive key whose last segment (digits
      ignored) is in ``_SAFE_LAST_SEGMENTS`` (``status``, ``at``, ``count``, ``decision``,
      ``provider``, ``type``) is kept: ``authorization_status``, ``grant_expires_at``,
      ``session_count``, ``oauth_provider``, ``token_type``. ``state`` is deliberately absent
      (OAuth ``state`` is a CSRF secret). Values kept this way are still redacted inside, so a
      ``grant_token`` nested in ``authorization_decision`` is removed.
   d. Any other sensitive key: the value is replaced by ``[REDACTED]``, whatever its type.
   e. *URLs.* A key whose last segment is ``url`` or ``uri`` and is not sensitive by name
      (``database_url`` is, by 3a) keeps a string value only if it is URL-shaped (starts with
      ``scheme://`` or ``/`` and contains no whitespace), after the scrubbing in 5. Any other
      value (a libpq ``key=value`` DSN, a non-string) is redacted.
   f. Otherwise the value is kept and walked: mappings by key; lists, tuples, sets and
      frozensets element by element (sets become lists); dataclass instances as a mapping of
      field name to value, so the name rules apply to field names; ``bytes`` and
      ``bytearray`` are decoded as UTF-8 with replacement characters and scrubbed as text.
      ``None``, ``bool``, ``int``, ``float`` and ``uuid.UUID`` are kept as they are. Any other
      object is replaced by its ``str()``, scrubbed (an object whose ``str()`` raises becomes
      ``<TypeName: str() failed>``). Nesting deeper than 32 levels, including a cycle, becomes
      ``[REDACTED]``.

5. **Free text is scrubbed** wherever a string is kept, in the record message, and in the
   exception text. In this order:

   a. an agent credential ``agp_<credential_id>_<secret>`` (docs/API_SPEC.md) keeps
      ``agp_<credential_id>_`` and loses the secret; any other ``agp_...`` token becomes
      ``agp_[REDACTED]``; a grant token or any other ``grt_...`` run, in any letter case,
      becomes ``grt_[REDACTED]`` (ADR-120); a webhook signing secret or any other
      ``whsec_...`` run, in any letter case, becomes ``whsec_[REDACTED]`` (ADR-180);
   b. ``Authorization`` / ``Proxy-Authorization`` followed by ``:`` or ``=`` keeps the header
      name and an auth scheme (``Bearer``, ``Basic``, ``Digest``, ...) and loses the credential;
   c. ``Bearer <token>`` anywhere (not directly after ``=``, so ``token_type=bearer`` stays)
      loses the token. ``Basic <token>`` anywhere loses the token if it is base64-shaped: at
      least 8 characters before any ``=`` padding, and padded, or containing a digit, ``+`` or
      ``/``, or a lower-case letter later followed by an upper-case one. So ``Basic
      dXNlcjpwYXNz`` is scrubbed and ``Basic checks passed`` or ``Basic Authentication`` is not;
   d. the userinfo of a ``scheme://user:pass@host`` URL becomes ``scheme://[REDACTED]@host``;
   e. a URL query or fragment parameter (after ``?``, ``&``, ``;`` or ``#``) is decided by
      rule 4 on its name: ``?access_token=[REDACTED]&page=2``, ``#access_token=[REDACTED]``.
      A redacted value runs to the next ``&``, ``;``, ``#`` or whitespace. The same holds for
      a percent-encoded query inside a value (``?next=%2Fcb%3Ftoken%3D[REDACTED]``): ``%3F``,
      ``%26``, ``%3B``, ``%23`` before the name and ``%3D`` after it, each possibly encoded
      again up to four times (``%253F``); such a value also ends at an encoded ``%26``,
      ``%3B`` or ``%23``. A partly encoded query, with only the separator or only the ``=``
      encoded (``/cb%3Ftoken=S``, ``/cb?token%3DS``, ``/cb%26token=S``), is read the same way;
   f. a quoted ``"name": value`` / ``'name': value`` pair (JSON, a Python ``dict`` repr) is
      decided by rule 4 on its name; a quoted value keeps its quotes. Escaped JSON (a JSON
      document inside a string, ``{\\"password\\": \\"S\\"}``, up to eight backslashes) is
      read the same way: the value runs to the same backslashes and quote not preceded by
      another backslash, and keeps them;
   g. a bare ``name=value`` pair (libpq conninfo, ``key=value`` log text, keyword-argument
      reprs), with optional spaces around ``=``, is decided by rule 4 on its name;
   h. a command-line flag ``-name value``, ``--name value`` or ``--name=value`` is decided by
      rule 4 on its name (``--password S``, ``--api-key=S``). A sensitive flag loses the next
      word even when the flag takes no value: over-redaction, accepted;
   i. a header or YAML line ``Name: value`` (unquoted name, optional spaces around ``:``, not
      ``://``) is decided by rule 4 on its name (``password: S``, ``X-Api-Key: S``), also
      inside a quoted string (``{"note": "password: S"}``, ``note='X-Api-Key: S'``). A name
      containing ``cookie`` (``Cookie``, ``Set-Cookie``) loses the rest of its line whatever
      the cookie names inside are, so ``Cookie: sid=S`` is scrubbed.

   In e-i a quoted value (``password='a b\\'c'``) is redacted up to its closing quote; a quoted
   value with no closing quote (often because the size cap below cut it) is redacted to the
   end of the text. An unquoted value runs to the next whitespace (``,``, ``}`` or ``]`` too
   in f), so trailing punctuation is redacted with it. A value already in redacted form
   (``[REDACTED]``, ``Bearer [REDACTED]``) is left as it is.

   **Status words.** An unquoted value that is exactly one word of ``_STATUS_WORD``
   (``expired``, ``missing``, ``invalid``, ``revoked``, ``none``, ``not``, ``set``, ...; any
   letter case), optionally followed by punctuation, is kept as a kept name's value is:
   ``token: expired`` and ``session: not found`` are logged as written. Anything else glued
   to the word (``expired.<jwt>``, ``not-S``), or a quoted value, is still redacted. Rules
   5a-5c run first, so an ``agp_`` / ``grt_`` / ``whsec_`` token or a ``Bearer`` credential
   never reaches this check.

   **How e-i scan.** Each rule makes one left-to-right pass over the text and never calls
   itself. A redacted value is consumed. A pair whose name is kept is *not* consumed: the pass
   continues right after its ``=`` or ``:``, so a pair inside a kept value is still found
   (``x=password=S``, ``note='token=S'``, ``?next=/cb?token=S``).

   **Bounded work.** Every pattern runs in time linear in the length of the text (anchored
   starts, possessive quantifiers, no nested scans of the same span). At most
   ``MAX_SCRUBBED_CHARS`` (100,000) characters of one string are scrubbed. The rest is not
   logged: it becomes ``[REDACTED] (N more characters not logged)``. If the cut falls inside a
   word, that whole word goes with the rest, so a secret split by the cut is not logged in
   part.

   Known limits of rule 5: a secret in prose with no name in front of it, a nested structure
   inside a ``repr`` under an innocent key, and an unquoted value that contains whitespace are
   not recognised. That is why rule 1 exists and why secrets must travel as ``Secret``.

6. **A log call never raises.** If anything goes wrong while a record is formatted, the line
   written is a minimal record: ``timestamp`` (the record's, or the current time if that is
   unusable), ``level``, ``logger``, ``correlation_id`` (only if it has the shape of a
   correlation ID) and ``message`` ``"[log record could not be formatted]"``. Nothing from the
   record's message, arguments, fields or exception is written in that case. A message whose
   arguments do not fit its template is logged as the template followed by
   ``[log arguments could not be formatted]``.

Over-redaction is accepted where a name is ambiguous; a leaked credential is not. Every
spelling the rule decides, in both directions, is pinned by ``tests/unit/test_logging.py``,
``tests/unit/test_log_scrubbing_robustness.py`` and ``tests/unit/test_log_scrubbing_polish.py``.
"""

from __future__ import annotations

import dataclasses
import enum
import functools
import json
import logging
import re
import sys
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from agentpay.domain.credential_marker import GRANT_PREFIX, WEBHOOK_SECRET_PREFIX
from agentpay.domain.secret import REDACTED, Secret
from agentpay.observability.correlation import current_correlation_id

__all__ = [
    "MAX_SCRUBBED_CHARS",
    "REDACTED",
    "JsonFormatter",
    "configure_logging",
    "is_sensitive_key",
    "normalise_key",
    "redact",
    "scrub_text",
]

# Rule 5, bounded work. Large enough for a long traceback; a string longer than this in a log
# line is a bug or an attack, and its tail is dropped rather than scanned or written raw.
MAX_SCRUBBED_CHARS = 100_000

# Rule 3a: matched anywhere in the compact (underscore-free) key.
_SENSITIVE_FRAGMENTS = (
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "secret",
    "credential",
    "grant",
    "session",
    "cookie",
    "bearer",
    "jwt",
    "pepper",
    "signature",
    "apikey",
    "privatekey",
    "signingkey",
    "accesskey",
    "encryptionkey",
    "clientkey",
    "hmackey",
    "masterkey",
    "databaseurl",
    "connectionstring",
    "mfacode",
    "verificationcode",
    "recoverycode",
    "backupcode",
    "codeverifier",
    # Abbreviations (M1 QA N2).
    "privkey",
    "sshkey",
    "rsakey",
    "dsakey",
    "pgpkey",
    "gpgkey",
    "connstr",
    "conninfo",
)
# Rule 3b: matched against the end of each segment, trailing digits ignored.
_SENSITIVE_SEGMENT_ENDINGS = (
    "auth",
    "authorization",
    "authentication",
    "token",
    "tokens",
    "otp",
    "nonce",
    "dsn",
)
# Rule 3c: matched against whole segments only, trailing digits ignored.
_SENSITIVE_SEGMENTS = frozenset({"pass", "pw", "pin", "sig", "pem", "cred", "creds"})
# Rule 3d: matched against the whole key only, trailing digits ignored.
_SENSITIVE_KEYS = frozenset({"key"})

_TOKEN_COUNT_KEYS = frozenset(
    {
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "input_tokens",
        "output_tokens",
        "max_tokens",
    }
)
_IDENTIFIER_NOUNS = frozenset({"grant", "credential"})
_SAFE_LAST_SEGMENTS = frozenset({"status", "at", "count", "decision", "provider", "type"})
_URL_LAST_SEGMENTS = frozenset({"url", "uri"})
_DIGITS = "0123456789"
_MAX_DEPTH = 32
# Names longer than this are decided without the cache, so the cache stays small.
_MAX_CACHED_NAME = 64

_CANONICAL_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"
)
# The look-behind makes each upper-case run one attempt, so a long run is not quadratic.
_PLURAL_ACRONYM = re.compile(r"(?<![A-Z])([A-Z]{2,}+)s(?![a-z])")
_UPPER_THEN_WORD = re.compile(r"(.)([A-Z][a-z]+)")
_LOWER_THEN_UPPER = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_URL_SHAPED = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]*+://|/)\S*+")
_URL_START = re.compile(r"/|[A-Za-z][A-Za-z0-9+.\-]*+://")

# Rule 5a. The possessive `++` and the look-ahead keep an already-scrubbed credential as it is.
_AGENT_CREDENTIAL = re.compile(r"agp_(?P<rest>[A-Za-z0-9_-]++)(?!\[REDACTED\])", re.IGNORECASE)
_AGENT_CREDENTIAL_PREFIX = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_"
)
# Rule 5a, ADR-120: a grant token embeds no identifier, so nothing after the prefix is kept.
_GRANT_TOKEN = re.compile(r"grt_[A-Za-z0-9_-]++(?!\[REDACTED\])", re.IGNORECASE)
# Rule 5a, ADR-180: nor does a webhook signing secret.
_WEBHOOK_SECRET = re.compile(r"whsec_[A-Za-z0-9_-]++(?!\[REDACTED\])", re.IGNORECASE)
# Rule 5b. The scheme is possessive so "Bearer" is never taken for the credential itself.
_AUTHORIZATION_HEADER = re.compile(
    r"\b(?P<head>(?:proxy[-_ ])?authorization[ \t]*+[:=][ \t]*+"
    r"(?:(?:bearer|basic|digest|negotiate|ntlm|token|apikey)[ \t]++)?+)"
    r"(?!agp_|grt_|whsec_)[^\s,;\"']++",
    re.IGNORECASE,
)
# Rule 5c: RFC 6750 / RFC 7235 token68 characters.
_BEARER_TOKEN = re.compile(
    r"(?<![=\w])(?P<head>bearer[ \t]++)(?!agp_|grt_|whsec_)[A-Za-z0-9\-._~+/]++=*+",
    re.IGNORECASE,
)
_BASIC_CREDENTIAL = re.compile(
    r"(?<![=\w])(?P<head>basic[ \t]++)(?P<token>[A-Za-z0-9\-._~+/]++)(?P<pad>=*+)",
    re.IGNORECASE,
)
_BASE64_ONLY_CHARACTER = re.compile(r"[0-9+/]")
_LOWER_CASE = re.compile(r"[a-z]")
_UPPER_CASE = re.compile(r"[A-Z]")
_MIN_BASIC_TOKEN = 8
# Rule 5d. Anchored on the start of a run of scheme characters, so a long run is tried once
# rather than from each of its letters; the authority runs to the next '/', '?', '#' or space.
_URL_USERINFO = re.compile(
    r"(?<![A-Za-z0-9+.\-])(?P<scheme>[A-Za-z0-9+.\-]*+)://(?P<authority>[^\s/?#]*+)"
)
_ASCII_LETTER = re.compile(r"[A-Za-z]")

# Rules 5e-5i match only the head (separator, name, '=' or ':'); the value is read afterwards,
# and only when the name needs it, so a kept pair's value is scanned once, by the same pass.
_QUERY_HEAD = re.compile(r"[?&;#](?P<name>[^=&;#?\s]++)=")
# Rule 5e, percent-encoded: '?', '&', ';', '#' and '=' as %3F, %26, %3B, %23 and %3D, each
# possibly encoded again (%253F). The repeat is bounded so a run of '%25' costs constant work
# per position. A partly encoded query (``%3Ftoken=S``, ``?token%3DS``) is read here too; a
# head with both separators literal is left to _QUERY_HEAD, so no pair is decided twice.
_ENCODED_QUERY_HEAD = re.compile(
    r"(?P<enc>%(?:25){0,4}+(?:3F|26|3B|23))?(?(enc)|[?&;#])"
    r"(?P<name>[^%=&;#?\s]++)"
    r"(?(enc)(?:=|%(?:25){0,4}+3D)|%(?:25){0,4}+3D)",
    re.IGNORECASE,
)
# Rule 5f. ``esc`` is the backslashes of an escaped JSON document (``\"password\": ...``); it
# is bounded so a long run of backslashes costs constant work per position.
_QUOTED_HEAD = re.compile(
    r"(?P<esc>\\{0,8})(?P<kq>[\"'])(?P<name>[A-Za-z_][\w.\-]*+)(?P=esc)(?P=kq)[ \t]*+:[ \t]*+"
)
# Names right after ?, &, ; or # are query parameters (5e); after '-' they are flags (5h).
_BARE_HEAD = re.compile(r"(?<![\w.\-?&;#])(?P<name>[A-Za-z_][\w.\-]*+)[ \t]*+=[ \t]*+")
_FLAG_HEAD = re.compile(r"(?<![\w.\-])--?+(?P<name>[A-Za-z_][\w.\-]*+)(?:[ \t]*+=[ \t]*+|[ \t]++)")
# A quote before the name is allowed (``"note": "password: S"``): a quoted JSON key cannot
# match, because its closing quote stands between the name and the ':'.
_HEADER_HEAD = re.compile(r"(?<![\w.\-])(?P<name>[A-Za-z_][\w.\-]*+)[ \t]*+:(?!//)[ \t]*+")

_SINGLE_QUOTED = re.compile(r"'(?:[^'\\]|\\.)*+'")
_DOUBLE_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*+"')
_UNQUOTED_VALUE = re.compile(r"\S++")
_QUERY_VALUE = re.compile(r"[^&;#\s]*+")
_ENCODED_QUERY_VALUE = re.compile(r"(?:[^%&;#\s]++|%(?!(?:25){0,4}+(?:26|3B|23)))*+", re.IGNORECASE)
# An ordinary word that says what state a secret is in, not the secret (``token: expired``,
# ``session: not found``). Kept only as a whole unquoted value, with trailing punctuation.
_STATUS_WORD = re.compile(
    r"(?:absent|consumed|denied|disabled|empty|expired|failed|invalid|locked|malformed"
    r"|mismatch|missing|no|none|not|null|ok|pending|present|provided|refused|rejected"
    r"|required|revoked|set|unknown|unset|unsupported|valid|verified)"
    r"[\"'.,;:!?)\]}]*+",
    re.IGNORECASE,
)
_JSON_UNQUOTED_VALUE = re.compile(r"(?![\[{(])[^\s,}\]]++")
_REST_OF_LINE = re.compile(r"[^\r\n]++")
_NON_SPACE_RUN = re.compile(r"\S*+")
# What rules 5a-5c and earlier passes leave behind; a later pass does not redact it again.
_ALREADY_REDACTED = re.compile(
    r"(?:(?:bearer|basic|digest|negotiate|ntlm|token|apikey)[ \t]++"
    r"(?:(?:agp|grt|whsec)_[A-Za-z0-9_-]*+)?)?"
    r"\[REDACTED\](?![^\s,;\"'&#)\]}])",
    re.IGNORECASE,
)

_UNFORMATTABLE_RECORD = "[log record could not be formatted]"
_LAST_RESORT_LINE = json.dumps({"message": _UNFORMATTABLE_RECORD})
# Logger names, level names and correlation IDs written on the minimal line must look like one.
_SAFE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")

# Attributes every LogRecord carries; anything else on a record came from `extra=`.
# uvicorn adds `color_message`, an ANSI-coloured duplicate of `message`.
_RECORD_ATTRIBUTES = frozenset(vars(logging.makeLogRecord({}))) | {
    "message",
    "asctime",
    "color_message",
}


class _Verdict(enum.Enum):
    """What rule 4 does with the value under a name."""

    KEEP = enum.auto()  # keep it, redacting inside it
    REDACT = enum.auto()
    UUID = enum.auto()  # keep only a canonical UUID
    UUID_LIST = enum.auto()  # keep only a list or tuple of canonical UUIDs
    URL = enum.auto()  # keep only a URL-shaped string


def normalise_key(key: str) -> str:
    """Return ``key`` in ``snake_case`` as described in rule 2 of the module docstring."""
    # "IDs" would otherwise split as "I_Ds"; make the plural ending a normal lower-case word.
    key = _PLURAL_ACRONYM.sub(lambda m: m.group(1).capitalize() + "s", key)
    key = _UPPER_THEN_WORD.sub(r"\1_\2", key)
    key = _LOWER_THEN_UPPER.sub(r"\1_\2", key)
    return _NON_ALNUM.sub("_", key.lower()).strip("_")


def _is_sensitive_name(normalised: str) -> bool:
    segments = [segment.rstrip(_DIGITS) for segment in normalised.split("_")]
    compact = normalised.replace("_", "")
    return (
        normalised.rstrip(_DIGITS + "_") in _SENSITIVE_KEYS
        or any(fragment in compact for fragment in _SENSITIVE_FRAGMENTS)
        or any(seg.endswith(_SENSITIVE_SEGMENT_ENDINGS) for seg in segments if seg)
        or any(seg in _SENSITIVE_SEGMENTS for seg in segments)
    )


def is_sensitive_key(key: str) -> bool:
    """True if ``key`` names a secret by rule 3 (rule 4 may still keep its value)."""
    return _is_sensitive_name(normalise_key(key))


def _is_canonical_uuid(value: Any) -> bool:
    if isinstance(value, uuid.UUID):
        return True
    return isinstance(value, str) and _CANONICAL_UUID.fullmatch(value) is not None


def _identifier_kind(segments: list[str]) -> str | None:
    """``"one"`` for ``*grant_id``, ``"many"`` for ``*grant_ids``, else None (rule 4b)."""
    if len(segments) < 2 or segments[-2] not in _IDENTIFIER_NOUNS:
        return None
    prefix = "_".join(segments[:-2])
    if prefix and _is_sensitive_name(prefix):
        return None
    return {"id": "one", "ids": "many"}.get(segments[-1])


def _decide(key: str) -> _Verdict:
    normalised = normalise_key(key)
    if normalised in _TOKEN_COUNT_KEYS:
        return _Verdict.KEEP
    segments = normalised.split("_")
    kind = _identifier_kind(segments)
    if kind == "one":
        return _Verdict.UUID
    if kind == "many":
        return _Verdict.UUID_LIST
    if _is_sensitive_name(normalised):
        if segments[-1].rstrip(_DIGITS) in _SAFE_LAST_SEGMENTS:
            return _Verdict.KEEP
        return _Verdict.REDACT
    if segments[-1] in _URL_LAST_SEGMENTS:
        return _Verdict.URL
    return _Verdict.KEEP


_decide_cached = functools.lru_cache(maxsize=2048)(_decide)


def _verdict(key: str) -> _Verdict:
    return _decide_cached(key) if len(key) <= _MAX_CACHED_NAME else _decide(key)


def _is_secret_type(value: Any) -> bool:
    # pydantic SecretStr / SecretBytes are recognised by their accessor, so this module does
    # not import pydantic.
    return isinstance(value, Secret) or callable(getattr(type(value), "get_secret_value", None))


def _safe_str(value: Any) -> str:
    try:
        return str(value)
    except Exception:  # a log line must not fail because a value's __str__ does
        return f"<{type(value).__name__}: str() failed>"


# ---- rule 5: free text ---------------------------------------------------------------------------


def _scrub_agent_credential(match: re.Match[str]) -> str:
    prefix = _AGENT_CREDENTIAL_PREFIX.match(match["rest"])
    return f"agp_{prefix.group() if prefix else ''}{REDACTED}"


def _scrub_basic_credential(match: re.Match[str]) -> str:
    token = match["token"]
    if len(token) < _MIN_BASIC_TOKEN:
        return match.group(0)
    lower = _LOWER_CASE.search(token)
    base64_shaped = (
        bool(match["pad"])
        or _BASE64_ONLY_CHARACTER.search(token) is not None
        or (lower is not None and _UPPER_CASE.search(token, lower.end()) is not None)
    )
    return match["head"] + REDACTED if base64_shaped else match.group(0)


def _scrub_userinfo(match: re.Match[str]) -> str:
    authority = match["authority"]
    at = authority.rfind("@")
    if at <= 0 or _ASCII_LETTER.search(match["scheme"]) is None:
        return match.group(0)
    return f"{match['scheme']}://{REDACTED}{authority[at:]}"


# A value reader gets the text, the position right after a head, and the head; it returns
# (end of the value, start of its content, end of its content), or None if there is no value.
_Span = tuple[int, int, int]
_ValueReader = Callable[[str, int, re.Match[str]], _Span | None]


def _read_quoted(text: str, pos: int) -> _Span | None:
    quote = text[pos : pos + 1]
    pattern = _SINGLE_QUOTED if quote == "'" else _DOUBLE_QUOTED if quote == '"' else None
    if pattern is None:
        return None
    match = pattern.match(text, pos)
    if match is None:
        # No closing quote: the value runs past the end of this text (often the size cap
        # cut it), so all of the rest belongs to it.
        return (len(text), pos + 1, len(text))
    return (match.end(), pos + 1, match.end() - 1)


def _read_escaped_quoted(text: str, pos: int, escape: str) -> _Span | None:
    """A value quoted as ``\\"...\\"`` in escaped JSON, closed by the same escape and quote."""
    opening = pos + len(escape)
    quote = text[opening : opening + 1]
    if quote not in ("'", '"') or not text.startswith(escape, pos):
        return None
    closing = escape + quote
    search = opening + 1
    while (found := text.find(closing, search)) != -1:
        # A closing preceded by another backslash is an escaped quote inside the value.
        if text[found - 1] != "\\":
            return (found + len(closing), opening + 1, found)
        search = found + 1
    return (len(text), opening + 1, len(text))


def _read_word(text: str, pos: int, pattern: re.Pattern[str] = _UNQUOTED_VALUE) -> _Span | None:
    match = pattern.match(text, pos)
    return None if match is None else (match.end(), pos, match.end())


def _read_bare_value(text: str, pos: int, head: re.Match[str]) -> _Span | None:
    return _read_quoted(text, pos) or _read_word(text, pos)


def _read_query_value(text: str, pos: int, head: re.Match[str]) -> _Span | None:
    return _read_word(text, pos, _QUERY_VALUE)


def _read_encoded_query_value(text: str, pos: int, head: re.Match[str]) -> _Span | None:
    return _read_word(text, pos, _ENCODED_QUERY_VALUE)


def _read_json_value(text: str, pos: int, head: re.Match[str]) -> _Span | None:
    if head["esc"] and (escaped := _read_escaped_quoted(text, pos, head["esc"])):
        return escaped
    if text[pos : pos + 1] in ("b", "B") and (quoted := _read_quoted(text, pos + 1)):
        return quoted
    return _read_quoted(text, pos) or _read_word(text, pos, _JSON_UNQUOTED_VALUE)


def _read_header_value(text: str, pos: int, head: re.Match[str]) -> _Span | None:
    if "cookie" in head["name"].lower():
        return _read_word(text, pos, _REST_OF_LINE)
    return _read_quoted(text, pos) or _read_word(text, pos)


def _scrub_pairs(
    text: str, head_pattern: re.Pattern[str], read: _ValueReader, *, keep_quotes: bool = False
) -> str:
    """One pass of rules 5e-5i: never recursive, linear in ``len(text)``.

    A redacted value is consumed (heads inside it are skipped). A kept value is not: the
    pattern continues right after the head, so pairs inside the value are decided in turn.
    """
    parts: list[str] = []
    copied_to = 0
    for head in head_pattern.finditer(text):
        if head.start() < copied_to:
            continue
        verdict = _verdict(head["name"])
        start = head.end()
        if verdict is _Verdict.KEEP or _ALREADY_REDACTED.match(text, start):
            continue
        # An unquoted value never contains whitespace, so a URL start makes it URL-shaped.
        if verdict is _Verdict.URL and _URL_START.match(text, start):
            continue
        span = read(text, start, head)
        if span is None:
            continue
        end, value_start, value_end = span
        if verdict is _Verdict.UUID and _CANONICAL_UUID.fullmatch(text, value_start, value_end):
            continue
        if verdict is _Verdict.URL and _URL_SHAPED.fullmatch(text, value_start, value_end):
            continue
        if value_start == start and _STATUS_WORD.fullmatch(text, value_start, value_end):
            continue
        parts.append(text[copied_to:start])
        if keep_quotes and value_start > start:
            quote = text[value_start - 1]
            escape = head.groupdict().get("esc") or ""
            if not text.startswith(escape, value_start - 1 - len(escape)):
                escape = ""
            # An unterminated value (it ran to the end of the text) gets no closing quote.
            closing = f"{escape}{quote}" if value_end < end else ""
            parts.append(f"{escape}{quote}{REDACTED}{closing}")
        else:
            parts.append(REDACTED)
        copied_to = end
    if not parts:
        return text
    parts.append(text[copied_to:])
    return "".join(parts)


def _scrub(text: str) -> str:
    text = _AGENT_CREDENTIAL.sub(_scrub_agent_credential, text)
    text = _GRANT_TOKEN.sub(GRANT_PREFIX + REDACTED, text)
    text = _WEBHOOK_SECRET.sub(WEBHOOK_SECRET_PREFIX + REDACTED, text)
    text = _AUTHORIZATION_HEADER.sub(lambda m: m["head"] + REDACTED, text)
    text = _BEARER_TOKEN.sub(lambda m: m["head"] + REDACTED, text)
    text = _BASIC_CREDENTIAL.sub(_scrub_basic_credential, text)
    text = _URL_USERINFO.sub(_scrub_userinfo, text)
    text = _scrub_pairs(text, _QUERY_HEAD, _read_query_value)
    text = _scrub_pairs(text, _ENCODED_QUERY_HEAD, _read_encoded_query_value)
    text = _scrub_pairs(text, _QUOTED_HEAD, _read_json_value, keep_quotes=True)
    text = _scrub_pairs(text, _BARE_HEAD, _read_bare_value)
    text = _scrub_pairs(text, _FLAG_HEAD, _read_bare_value)
    return _scrub_pairs(text, _HEADER_HEAD, _read_header_value)


def scrub_text(text: str) -> str:
    """Return ``text`` with the free-text secrets of rule 5 replaced by ``[REDACTED]``."""
    if len(text) <= MAX_SCRUBBED_CHARS:
        return _scrub(text)
    cut = MAX_SCRUBBED_CHARS
    if not text[cut].isspace():
        # The cut is inside a word: drop the whole word, so no part of a secret is logged.
        partial = _NON_SPACE_RUN.match(text[cut - 1 :: -1])
        cut -= partial.end() if partial is not None else 0
    omitted = len(text) - cut
    return f"{_scrub(text[:cut])}{REDACTED} ({omitted} more characters not logged)"


# ---- rules 1-4: structured values ----------------------------------------------------------------


def _redact_entry(key: str, value: Any, depth: int) -> Any:
    verdict = _verdict(key)
    if verdict is _Verdict.KEEP:
        return _redact(value, depth)
    if verdict is _Verdict.UUID:
        return value if _is_canonical_uuid(value) else REDACTED
    if verdict is _Verdict.UUID_LIST:
        if isinstance(value, list | tuple) and all(_is_canonical_uuid(v) for v in value):
            return value
        return REDACTED
    if verdict is _Verdict.URL and isinstance(value, str) and _URL_SHAPED.fullmatch(value):
        return scrub_text(value)
    return REDACTED


def _redact(value: Any, depth: int) -> Any:
    if depth > _MAX_DEPTH or _is_secret_type(value):
        return REDACTED
    if isinstance(value, str):
        return scrub_text(value)
    if value is None or isinstance(value, bool | int | float | uuid.UUID):
        return value
    inner = depth + 1
    if isinstance(value, Mapping):
        return {str(k): _redact_entry(str(k), v, inner) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_redact(v, inner) for v in value]
    if isinstance(value, bytes | bytearray):
        return scrub_text(bytes(value).decode("utf-8", errors="replace"))
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _redact_entry(field.name, getattr(value, field.name, REDACTED), inner)
            for field in dataclasses.fields(value)
        }
    return scrub_text(_safe_str(value))


def redact(value: Any) -> Any:
    """Return a copy of ``value`` with secrets removed by the rule in the module docstring."""
    return _redact(value, 0)


# ---- rule 6: the formatter -----------------------------------------------------------------------


def _json_default(value: Any) -> str:
    # After redact() only values JSON cannot encode natively (uuid.UUID) reach here.
    return REDACTED if _is_secret_type(value) else scrub_text(_safe_str(value))


def _message(record: logging.LogRecord) -> str:
    try:
        return record.getMessage()
    except Exception:
        # The stdlib fallback (Handler.handleError) prints the raw arguments to stderr, which
        # is the leak this formatter exists to prevent. Log the template without them instead.
        return f"{_safe_str(record.msg)} [log arguments could not be formatted]"


def _label(value: object) -> str | None:
    return value if isinstance(value, str) and _SAFE_LABEL.fullmatch(value) else None


def _timestamp(record: logging.LogRecord) -> str:
    try:
        return datetime.fromtimestamp(record.created, tz=UTC).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return datetime.now(UTC).isoformat()


def _minimal_line(record: logging.LogRecord) -> str:
    """Rule 6: the line written when a record cannot be formatted. Built from nothing that can
    carry a secret, and it cannot raise."""
    try:
        entry = {
            "timestamp": _timestamp(record),
            "level": _label(getattr(record, "levelname", None)) or "[unavailable]",
            "logger": _label(getattr(record, "name", None)) or "[unavailable]",
            "message": _UNFORMATTABLE_RECORD,
        }
        correlation_id = _label(getattr(record, "correlation_id", None) or current_correlation_id())
        if correlation_id is not None:
            entry["correlation_id"] = correlation_id
        return json.dumps(entry)
    except Exception:
        return _LAST_RESORT_LINE


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        # Handler.handleError would print the raw arguments, and StreamHandler.emit re-raises
        # RecursionError into the caller; neither may happen because of a log line.
        try:
            return self._format(record)
        except Exception:
            return _minimal_line(record)

    def _format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": scrub_text(_message(record)),
        }
        correlation_id = getattr(record, "correlation_id", None) or current_correlation_id()
        if correlation_id is not None:
            entry["correlation_id"] = correlation_id
        extras = {
            k: v
            for k, v in vars(record).items()
            if k not in _RECORD_ATTRIBUTES and k != "correlation_id"
        }
        entry.update(redact(extras))
        if record.exc_info:
            entry["exception"] = scrub_text(self.formatException(record.exc_info))
        return json.dumps(entry, default=_json_default)


def configure_logging(level: str) -> None:
    """Route all logging, including uvicorn's, through one JSON handler on stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True
