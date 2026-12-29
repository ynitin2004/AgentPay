"""The three agent tools: strict schemas, local argument validation and result shapes
(API_SPEC §20.2-§20.5; AGENT_RUNTIME §2.5; ARCHITECTURE §20.1; ADR-183).

The schemas are the only thing model-facing code may see of the adapter. Validation here is
defence in depth: the API re-checks every rule and is authoritative. It is stricter than JSON
Schema alone in three ways the spec requires:

- ``amount_minor`` must be a Python ``int`` token (not ``bool``, not ``float`` even when
  integral, not a digit string) before ``domain.money.parse_purchase_amount`` judges it,
  because some JSON Schema validators accept ``1.0`` as an integer.
- Text follows API_SPEC §1.4: NFC first, length in code points, no control characters
  (``domain.text``), no leading or trailing whitespace or invisible character, and no
  secret prefix in any disguise (``domain.credential_marker.contains_secret_prefix``). This
  mirrors the API's own purchase text rule, which lives in ``agentpay.application`` and
  cannot be imported from a client (ADR-183).
- ``currency`` is the upper-case enum only; the API also accepts lower case, the tool does not
  need to.

Errors never quote a value: a refused argument may be a pasted credential.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final

from agentpay.domain.credential_marker import contains_secret_prefix
from agentpay.domain.money import MAX_WIRE_AMOUNT_MINOR, MoneyError, parse_purchase_amount
from agentpay.domain.text import ControlCharacterError, refuse_control_characters

MERCHANT_ID_PATTERN: Final = "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"
REQUEST_ID_PATTERN: Final = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
MERCHANT_ID_MAX_LENGTH: Final = 64
PURPOSE_MAX_LENGTH: Final = 200
DESCRIPTION_MAX_LENGTH: Final = 1000
TOOL_CURRENCIES: Final = ("INR", "USD")

# fullmatch with re.ASCII: ``$`` alone would accept a trailing newline, and ``\d``-style
# classes would accept non-ASCII digits.
_MERCHANT_ID: Final = re.compile(MERCHANT_ID_PATTERN[1:-1], re.ASCII)
_UUID: Final = re.compile(REQUEST_ID_PATTERN[1:-1], re.ASCII)
_EDGE_CATEGORIES: Final = frozenset({"Zs", "Zl", "Zp", "Cf"})
# Format characters (Cf) are invisible and include the bidirectional overrides (U+202E) that can
# make text read differently from what is sent (AGENT_RUNTIME §5 P14). The two joiners are kept:
# Indic scripts and emoji sequences need them. The user-text rule uses the same set.
ALLOWED_FORMAT_CHARACTERS: Final = frozenset("\u200c\u200d")

CREATE_FIELDS: Final = ("merchant_id", "amount_minor", "currency", "purpose", "description")


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def as_json_schema(value: Any) -> Any:
    """A plain ``dict``/``list`` copy of a frozen tool schema, for serialisation."""
    if isinstance(value, Mapping):
        return {key: as_json_schema(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [as_json_schema(item) for item in value]
    return value


CREATE_PURCHASE_REQUEST_TOOL: Final[Mapping[str, Any]] = _freeze(
    {
        "name": "create_purchase_request",
        "description": "Propose a purchase. The backend decides; this never approves or pays.",
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": list(CREATE_FIELDS),
            "properties": {
                "merchant_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MERCHANT_ID_MAX_LENGTH,
                    "pattern": MERCHANT_ID_PATTERN,
                },
                "amount_minor": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_WIRE_AMOUNT_MINOR,
                },
                "currency": {"type": "string", "enum": list(TOOL_CURRENCIES)},
                "purpose": {"type": "string", "minLength": 1, "maxLength": PURPOSE_MAX_LENGTH},
                "description": {"type": ["string", "null"], "maxLength": DESCRIPTION_MAX_LENGTH},
            },
        },
    }
)

GET_PURCHASE_STATUS_TOOL: Final[Mapping[str, Any]] = _freeze(
    {
        "name": "get_purchase_status",
        "description": "Read the backend's current status of a purchase this session created.",
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["request_id"],
            "properties": {"request_id": {"type": "string", "pattern": REQUEST_ID_PATTERN}},
        },
    }
)

LIST_AGENT_ALLOWED_MERCHANTS_TOOL: Final[Mapping[str, Any]] = _freeze(
    {
        "name": "list_agent_allowed_merchants",
        "description": "List merchant IDs the agent's current policy allows. Read-only.",
        "parameters": {"type": "object", "additionalProperties": False, "properties": {}},
    }
)

TOOL_SCHEMAS: Final = (
    CREATE_PURCHASE_REQUEST_TOOL,
    GET_PURCHASE_STATUS_TOOL,
    LIST_AGENT_ALLOWED_MERCHANTS_TOOL,
)


class ToolErrorCategory(StrEnum):
    """API_SPEC §20.5."""

    INVALID_ARGUMENTS = "invalid_arguments"
    ADAPTER_ERROR = "adapter_error"
    AUTHENTICATION_FAILED = "authentication_failed"
    NOT_PERMITTED = "not_permitted"
    NOT_FOUND = "not_found"
    TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"
    RATE_LIMITED = "rate_limited"


@dataclass(frozen=True, slots=True)
class ToolFailure:
    """``{"ok": false, ...}`` (§20.5). ``fields`` names arguments only for
    ``invalid_arguments``; nothing from a problem body is carried.

    ``status`` and ``problem_code`` are for the runner's operator line (AGENT_RUNTIME §3.3,
    ``FAILED: <step> -> <status> <problem code>``) and are not part of ``to_dict``, the shape a
    model-facing caller may pass on."""

    error: ToolErrorCategory
    retry_after: int | None = None
    fields: tuple[str, ...] = ()
    status: int | None = None
    problem_code: str | None = None
    ok: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "error": self.error.value,
            "retry_after": self.retry_after,
            "fields": list(self.fields),
        }


class ToolArgumentError(ValueError):
    """Local validation refused the arguments. Carries field names only, never a value."""

    def __init__(self, fields: tuple[str, ...]) -> None:
        names = ", ".join(fields) if fields else "arguments must be an object"
        super().__init__(f"invalid tool arguments: {names}")
        self.fields = fields


@dataclass(frozen=True, slots=True)
class PurchaseArguments:
    """Validated ``create_purchase_request`` arguments, normalised as the API would."""

    merchant_id: str
    amount_minor: int
    currency: str
    purpose: str
    description: str | None

    def __repr__(self) -> str:
        return (
            f"PurchaseArguments(merchant_id={self.merchant_id!r}, "
            f"amount_minor={self.amount_minor}, currency={self.currency!r})"
        )

    def body(self) -> dict[str, Any]:
        """The §6.14 body. ``description: null`` is sent as an absent member (§20.2)."""
        body: dict[str, Any] = {
            "merchant_id": self.merchant_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "purpose": self.purpose,
        }
        if self.description is not None:
            body["description"] = self.description
        return body


def is_merchant_id(value: object) -> bool:
    return (
        type(value) is str
        and len(value) <= MERCHANT_ID_MAX_LENGTH
        and _MERCHANT_ID.fullmatch(value) is not None
    )


def is_request_id(value: object) -> bool:
    return type(value) is str and _UUID.fullmatch(value) is not None


def _object(arguments: object) -> Mapping[str, object]:
    if not isinstance(arguments, Mapping) or not all(type(key) is str for key in arguments):
        raise ToolArgumentError(())
    return arguments


def _amount(value: object) -> int:
    # type() and not isinstance(): bool is an int subclass. parse_purchase_amount alone would
    # also accept a digit string, which §1.7 refuses, and allows up to BIGINT.
    if type(value) is not int or not 1 <= value <= MAX_WIRE_AMOUNT_MINOR:
        raise ValueError
    return value


def _blank(character: str) -> bool:
    return character.isspace() or unicodedata.category(character) in _EDGE_CATEGORIES


def _text(value: object, *, minimum: int, maximum: int) -> str:
    if type(value) is not str:
        raise ValueError
    if any(unicodedata.category(character) == "Cs" for character in value):
        raise ValueError
    text = unicodedata.normalize("NFC", value)
    if not minimum <= len(text) <= maximum:
        raise ValueError
    refuse_control_characters(text)
    if any(
        unicodedata.category(character) == "Cf" and character not in ALLOWED_FORMAT_CHARACTERS
        for character in text
    ):
        raise ValueError
    if text and (_blank(text[0]) or _blank(text[-1])):
        raise ValueError
    if contains_secret_prefix(text):
        raise ValueError
    return text


def parse_create_purchase_arguments(arguments: object) -> PurchaseArguments:
    """Validate ``create_purchase_request`` arguments; ``ToolArgumentError`` names every bad
    or missing member, in schema order, then unknown members in the order given."""
    members = _object(arguments)
    bad: list[str] = [name for name in CREATE_FIELDS if name not in members]
    values: dict[str, Any] = {}

    def check(name: str, rule: Any) -> None:
        if name not in members:
            return
        try:
            values[name] = rule(members[name])
        except (ValueError, MoneyError, ControlCharacterError):
            bad.append(name)

    def merchant(value: object) -> str:
        if not is_merchant_id(value):
            raise ValueError
        return str(value)

    def currency(value: object) -> str:
        if type(value) is not str or value not in TOOL_CURRENCIES:
            raise ValueError
        return value

    check("merchant_id", merchant)
    check("amount_minor", _amount)
    check("currency", currency)
    check("purpose", lambda value: _text(value, minimum=1, maximum=PURPOSE_MAX_LENGTH))
    check(
        "description",
        lambda value: (
            None if value is None else _text(value, minimum=0, maximum=DESCRIPTION_MAX_LENGTH)
        ),
    )
    ordered: list[str] = [name for name in CREATE_FIELDS if name in bad]
    ordered += [name for name in members if name not in CREATE_FIELDS]
    if ordered:
        raise ToolArgumentError(tuple(ordered))
    # Both members passed on their own; the domain value type is the final word on the pair.
    amount = parse_purchase_amount(values["amount_minor"], values["currency"])
    return PurchaseArguments(
        merchant_id=values["merchant_id"],
        amount_minor=amount.amount_minor,
        currency=amount.currency,
        purpose=values["purpose"],
        description=values["description"],
    )


def parse_status_arguments(arguments: object) -> str:
    """The ``request_id`` of ``get_purchase_status``."""
    members = _object(arguments)
    unknown = tuple(name for name in members if name != "request_id")
    request_id = members.get("request_id")
    if not is_request_id(request_id):
        raise ToolArgumentError(("request_id", *unknown))
    if unknown:
        raise ToolArgumentError(unknown)
    return str(request_id)


def parse_list_allowed_merchants_arguments(arguments: object) -> None:
    """``list_agent_allowed_merchants`` takes nothing; ``None`` counts as ``{}``."""
    if arguments is None:
        return
    members = _object(arguments)
    if members:
        raise ToolArgumentError(tuple(members))


@dataclass(frozen=True, slots=True)
class PurchaseCreated:
    """``create_purchase_request`` result (§20.2). ``DENY`` is a result, not an error."""

    request_id: str
    status: str
    decision: str
    reason_codes: tuple[str, ...]
    merchant_id: str
    amount_minor: int
    currency: str
    expires_at: str | None
    replayed: bool = False
    ok: bool = field(default=True, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "request_id": self.request_id,
            "status": self.status,
            "decision": self.decision,
            "reason_codes": list(self.reason_codes),
            "merchant_id": self.merchant_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True, slots=True)
class PurchaseStatus:
    """``get_purchase_status`` result (§20.3). No grant or execution IDs."""

    request_id: str
    status: str
    decision: str
    reason_codes: tuple[str, ...]
    merchant_id: str
    amount_minor: int
    currency: str
    expires_at: str | None
    approval_outcome: str | None
    execution_status: str | None
    failure_code: str | None
    ok: bool = field(default=True, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "request_id": self.request_id,
            "status": self.status,
            "decision": self.decision,
            "reason_codes": list(self.reason_codes),
            "merchant_id": self.merchant_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "expires_at": self.expires_at,
            "approval_outcome": self.approval_outcome,
            "execution_status": self.execution_status,
            "failure_code": self.failure_code,
        }


@dataclass(frozen=True, slots=True)
class AllowedMerchants:
    """``list_agent_allowed_merchants`` result (§20.4)."""

    merchant_ids: tuple[str, ...]
    ok: bool = field(default=True, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {"ok": True, "merchant_ids": list(self.merchant_ids)}
