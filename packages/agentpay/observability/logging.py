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
      ``agp_[REDACTED]``;
   b. ``Authorization`` / ``Proxy-Authorization`` followed by ``:`` or ``=`` keeps the header
      name and an auth scheme (``Bearer``, ``Basic``, ``Digest``, ...) and loses the credential;
   c. ``Bearer <token>`` anywhere (not directly after ``=``, so ``token_type=bearer`` stays)
      loses the token;
   d. the userinfo of a ``scheme://user:pass@host`` URL becomes ``scheme://[REDACTED]@host``;
   e. a URL query or fragment parameter (after ``?``, ``&``, ``;`` or ``#``) is decided by
      rule 4 on its name: ``?access_token=[REDACTED]&page=2``, ``#access_token=[REDACTED]``;
   f. a quoted ``"name": value`` / ``'name': value`` pair (JSON, a Python ``dict`` repr) is
      decided by rule 4 on its name; a quoted value keeps its quotes;
   g. a bare ``name=value`` pair (libpq conninfo, ``key=value`` log text, keyword-argument
      reprs), with optional spaces around ``=``, is decided by rule 4 on its name. A quoted
      value (``password='a b\\'c'``) is redacted up to its closing quote; an unquoted value
      runs to the next whitespace, so trailing punctuation is redacted with it.

   Known limits of rule 5: a secret in prose with no name in front of it, a nested structure
   inside a ``repr`` under an innocent key, and an unquoted value that contains whitespace are
   not recognised. That is why rule 1 exists and why secrets must travel as ``Secret``.

Over-redaction is accepted where a name is ambiguous; a leaked credential is not. Every
spelling the rule decides, in both directions, is pinned by ``tests/unit/test_logging.py``.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
import sys
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from agentpay.domain.secret import REDACTED, Secret
from agentpay.observability.correlation import current_correlation_id

__all__ = [
    "REDACTED",
    "JsonFormatter",
    "configure_logging",
    "is_sensitive_key",
    "normalise_key",
    "redact",
    "scrub_text",
]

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

_CANONICAL_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"
)
_PLURAL_ACRONYM = re.compile(r"([A-Z]{2,})s(?![a-z])")
_UPPER_THEN_WORD = re.compile(r"(.)([A-Z][a-z]+)")
_LOWER_THEN_UPPER = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_URL_SHAPED = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://|/)\S*")

# Rule 5a. The possessive `++` and the look-ahead keep an already-scrubbed credential as it is.
_AGENT_CREDENTIAL = re.compile(r"agp_(?P<rest>[A-Za-z0-9_-]++)(?!\[REDACTED\])", re.IGNORECASE)
_AGENT_CREDENTIAL_PREFIX = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_"
)
# Rule 5b. The scheme is possessive so "Bearer" is never taken for the credential itself.
_AUTHORIZATION_HEADER = re.compile(
    r"\b(?P<head>(?:proxy[-_ ])?authorization[ \t]*[:=][ \t]*"
    r"(?:(?:bearer|basic|digest|negotiate|ntlm|token|apikey)[ \t]+)?+)"
    r"(?!agp_)[^\s,;\"']+",
    re.IGNORECASE,
)
# Rule 5c: RFC 6750 token68 characters.
_BEARER_TOKEN = re.compile(
    r"(?<![=\w])(?P<head>bearer[ \t]+)(?!agp_)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE
)
# Rule 5d.
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)[^\s/?#]+@")
# Rule 5e.
_QUERY_PARAM = re.compile(r"([?&;#])([^=&;#?\s]+)=([^&;#\s]*)")
# Rule 5f.
_QUOTED_PAIR = re.compile(
    r"(?P<head>(?P<kq>[\"'])(?P<name>[A-Za-z_][\w.\-]*)(?P=kq)[ \t]*:[ \t]*)"
    r"(?:[bB]?(?P<vq>[\"'])(?P<qv>(?:\\.|(?!(?P=vq))[^\\])*)(?P=vq)"
    r"|(?P<uv>(?![\[{(])[^\s,}\]]+))"
)
# Rule 5g. Names right after ?, &, ; or # are query parameters, handled by rule 5e.
_BARE_PAIR = re.compile(
    r"(?<![\w.\-?&;#])(?P<head>(?P<name>[A-Za-z_][\w.\-]*)[ \t]*=[ \t]*)"
    r"(?:(?P<q>[\"'])(?P<qv>(?:\\.|(?!(?P=q))[^\\])*)(?P=q)|(?P<uv>\S+))"
)

# Attributes every LogRecord carries; anything else on a record came from `extra=`.
# uvicorn adds `color_message`, an ANSI-coloured duplicate of `message`.
_RECORD_ATTRIBUTES = frozenset(vars(logging.makeLogRecord({}))) | {
    "message",
    "asctime",
    "color_message",
}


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


def _is_secret_type(value: Any) -> bool:
    # pydantic SecretStr / SecretBytes are recognised by their accessor, so this module does
    # not import pydantic.
    return isinstance(value, Secret) or callable(getattr(type(value), "get_secret_value", None))


def _safe_str(value: Any) -> str:
    try:
        return str(value)
    except Exception:  # a log line must not fail because a value's __str__ does
        return f"<{type(value).__name__}: str() failed>"


def _decide_text_pair(name: str, value: str) -> str | None:
    """Replacement for a ``name``/``value`` pair found in text, or None to keep it (rule 4)."""
    decided = _redact_entry(name, value, 0)
    if decided == value:
        return None
    return decided if isinstance(decided, str) else REDACTED


def _scrub_agent_credential(match: re.Match[str]) -> str:
    prefix = _AGENT_CREDENTIAL_PREFIX.match(match["rest"])
    return f"agp_{prefix.group() if prefix else ''}{REDACTED}"


def _scrub_query_param(match: re.Match[str]) -> str:
    separator, name, value = match.groups()
    replacement = _decide_text_pair(name, value)
    return match.group(0) if replacement is None else f"{separator}{name}={replacement}"


def _scrub_quoted_pair(match: re.Match[str]) -> str:
    quote = match["vq"]
    value = match["qv"] if quote is not None else match["uv"]
    replacement = _decide_text_pair(match["name"], value)
    if replacement is None:
        return match.group(0)
    if quote is not None:
        return f"{match['head']}{quote}{replacement}{quote}"
    return f"{match['head']}{replacement}"


def _scrub_bare_pair(match: re.Match[str]) -> str:
    value = match["qv"] if match["q"] is not None else match["uv"]
    replacement = _decide_text_pair(match["name"], value)
    return match.group(0) if replacement is None else f"{match['head']}{replacement}"


def scrub_text(text: str) -> str:
    """Return ``text`` with the free-text secrets of rule 5 replaced by ``[REDACTED]``."""
    text = _AGENT_CREDENTIAL.sub(_scrub_agent_credential, text)
    text = _AUTHORIZATION_HEADER.sub(lambda m: m["head"] + REDACTED, text)
    text = _BEARER_TOKEN.sub(lambda m: m["head"] + REDACTED, text)
    text = _URL_USERINFO.sub(rf"\1{REDACTED}@", text)
    text = _QUERY_PARAM.sub(_scrub_query_param, text)
    text = _QUOTED_PAIR.sub(_scrub_quoted_pair, text)
    return _BARE_PAIR.sub(_scrub_bare_pair, text)


def _redact_entry(key: str, value: Any, depth: int) -> Any:
    normalised = normalise_key(key)
    segments = normalised.split("_")
    if normalised in _TOKEN_COUNT_KEYS:
        return _redact(value, depth)
    kind = _identifier_kind(segments)
    if kind == "one":
        return value if _is_canonical_uuid(value) else REDACTED
    if kind == "many":
        if isinstance(value, list | tuple) and all(_is_canonical_uuid(v) for v in value):
            return value
        return REDACTED
    if _is_sensitive_name(normalised):
        if segments[-1].rstrip(_DIGITS) in _SAFE_LAST_SEGMENTS:
            return _redact(value, depth)
        return REDACTED
    if segments[-1] in _URL_LAST_SEGMENTS:
        if isinstance(value, str) and _URL_SHAPED.fullmatch(value):
            return scrub_text(value)
        return REDACTED
    return _redact(value, depth)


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


def _json_default(value: Any) -> str:
    # After redact() only values JSON cannot encode natively (uuid.UUID) reach here.
    return REDACTED if _is_secret_type(value) else scrub_text(_safe_str(value))


def _message(record: logging.LogRecord) -> str:
    try:
        return record.getMessage()
    except (TypeError, ValueError):
        # The stdlib fallback (Handler.handleError) prints the raw arguments to stderr, which
        # is the leak this formatter exists to prevent. Log the template without them instead.
        return f"{_safe_str(record.msg)} [log arguments could not be formatted]"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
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
