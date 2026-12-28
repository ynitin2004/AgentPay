"""Request input for the human-only endpoints and ``POST /v1/purchase-requests``, read only
after the caller is authorised (API_SPEC §1.4, §1.6, §5; DATA_MODEL §9.8, §14). The purchase
endpoint, and approve and deny (§16.7), require ``Idempotency-Key`` instead of refusing it
(``InputRules``, ``400 idempotency_key_required`` / ``invalid_idempotency_key``, API_SPEC §5.2).

FastAPI would parse a declared body parameter before any dependency runs, so an
unauthenticated caller could learn how its body was parsed (API_SPEC §1.6 note). Instead no
route declares a body or query parameter: ``admin_input`` builds a dependency that depends on
the access dependency, then reads the body and the query string and applies step 6 of the
order of checks:

1. ``415 unsupported_media_type`` for a body that is not ``application/json`` (UTF-8);
2. ``400 idempotency_not_supported`` for any ``Idempotency-Key`` on a mutating endpoint;
3. ``422 forbidden_field`` for a server-owned name in the body or the query string, recorded
   as ``request.rejected`` in the caller's tenant, or as a ``security_events`` row with reason
   ``forbidden_field`` for a human with no tenant (a platform admin, or any seeded human on
   ``GET /v1/humans/me``) (R18, ADR-073);
4. ``422 validation_error`` for malformed JSON, a body that is not an object, a duplicate key,
   ``null`` (unless the endpoint allows it for that field), unknown query parameters, or a
   body on an endpoint that takes none.

Field-level validation (types, unknown fields) is done by the route with the endpoint's
transport model, and the business rules by the use case; both answer ``422
validation_error``. No caller value is echoed in a problem; a location names a field of the
endpoint, or only ``query`` for a parameter the endpoint does not have.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
of the dependencies built in ``admin_input`` at definition time.
"""

import decimal
import json
import logging
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Annotated, Any, NoReturn, Protocol

from fastapi import Depends, Request
from pydantic import BaseModel, ValidationError

from agentpay.application.context import AgentContext, PlatformAdminContext, RequestOrigin
from agentpay.application.create_purchase_request import check_idempotency_key
from agentpay.application.errors import InvalidIdempotencyKeyError
from agentpay.application.get_current_human import CurrentHumanContext
from agentpay.application.record_rejection import RecordRejection
from agentpay.audit.actions import SERVER_OWNED_FIELDS
from agentpay.audit.records import Actor
from agentpay.domain.problem_details import ProblemCode, ProblemDetails
from apps.api.auth import request_origin
from apps.api.errors import ProblemError

logger = logging.getLogger(__name__)

IDEMPOTENCY_KEY_HEADER = "idempotency-key"
_JSON_MEDIA_TYPE = "application/json"


class AuthorisedCaller(Protocol):
    """What the access dependency yields: ``AdminContext`` or ``PlatformAdminContext``."""

    @property
    def tenant_id(self) -> uuid.UUID | None: ...

    @property
    def actor(self) -> Actor: ...

    @property
    def correlation_id(self) -> str: ...


class BodyRule(Enum):
    JSON_OBJECT = "json_object"
    """POST/PATCH with fields: a JSON object is required."""
    OPTIONAL_JSON_OBJECT = "optional_json_object"
    """POST whose body may be absent (approve, deny): an empty body is ``{}``; a non-empty
    body must be a JSON object with ``Content-Type: application/json``."""
    EMPTY = "empty"
    """POST that takes no input (revoke): any non-empty body is refused."""
    IGNORED = "ignored"
    """GET: the body has no meaning and is not read."""


@dataclass(frozen=True, slots=True)
class InputRules:
    body: BodyRule
    allowed_owned_fields: frozenset[str] = frozenset()
    """Server-owned names this endpoint accepts (``scopes`` on register, ``status`` on PATCH)."""
    query_fields: frozenset[str] = frozenset()
    nullable_fields: frozenset[str] = frozenset()
    """Body fields whose contract allows ``null`` (policy ``base_version``, ``valid_until``);
    every other top-level ``null`` is refused here."""
    idempotency_key_required: bool = False
    """``POST /v1/purchase-requests`` (API_SPEC §5.2) and approve/deny (§16.7): the key is
    required and checked instead of refused with ``idempotency_not_supported``."""
    unknown_owned_query_fields: frozenset[str] = frozenset()
    """Server-owned names this endpoint answers as an unknown query parameter (``422
    validation_error``) instead of ``forbidden_field``: ``status`` and ``decision`` on ``GET
    /v1/approvals``, whose status is fixed (API_SPEC §16.1)."""
    agent_query_fields: frozenset[str] | None = None
    """The query parameters an agent caller may send, when fewer than ``query_fields``
    (``GET /v1/purchase-requests``: no ``agent_id``, ADR-083 (2)). A server-owned name
    outside it is ``422 forbidden_field`` for an agent."""


@dataclass(frozen=True, slots=True)
class AdminRequest[C]:
    caller: C
    origin: RequestOrigin
    body: Mapping[str, Any]
    """The decoded JSON object; empty when the endpoint takes no body."""
    query: Mapping[str, str]
    idempotency_key: str | None = None
    """The checked ``Idempotency-Key``; set exactly when the rules require one."""


def problem(
    code: ProblemCode, status: int, detail: str, origin: RequestOrigin, **extensions: Any
) -> ProblemError:
    return ProblemError(
        ProblemDetails(
            code=code,
            status=status,
            detail=detail,
            correlation_id=origin.correlation_id,
            extensions=extensions,
        )
    )


def error_item(location: Iterable[str], message: str, kind: str) -> dict[str, Any]:
    """One entry of the ``errors`` extension (API_SPEC §2.2): never the offending value."""
    return {"location": list(location), "message": message, "type": kind}


def validation_error(origin: RequestOrigin, errors: list[dict[str, Any]]) -> ProblemError:
    return problem(
        ProblemCode.VALIDATION_ERROR,
        422,
        f"The request has {len(errors)} invalid field(s).",
        origin,
        errors=errors,
    )


def validate_body[ModelT: BaseModel](
    model: type[ModelT], body: Mapping[str, Any], origin: RequestOrigin
) -> ModelT:
    """``body`` as the endpoint's transport model, or ``422 validation_error``."""
    try:
        return model.model_validate(dict(body))
    except ValidationError as error:
        # `input` and `ctx` are dropped: they echo caller data, which may be a secret.
        raise validation_error(
            origin,
            [
                error_item(
                    ["body", *(str(part) for part in item.get("loc", ()))],
                    str(item.get("msg", "")),
                    str(item.get("type", "")),
                )
                for item in error.errors()
            ],
        ) from None


def admin_input[C: AuthorisedCaller](
    access: Callable[..., C], rules: InputRules, record: RecordRejection | None
) -> Callable[..., AdminRequest[C]]:
    """The dependency a human-only route takes instead of body and query parameters.

    ``record`` writes R18; ``None`` only in an application built without identity wiring,
    where ``access`` already fails closed before any input is read.
    """

    async def body_after_access(
        request: Request, caller: Annotated[Any, Depends(access)]
    ) -> tuple[Any, bytes]:
        # The access dependency has run (and passed) before a byte of the body is read.
        if rules.body is BodyRule.IGNORED:
            return caller, b""
        return caller, await request.body()

    def checked_input(
        request: Request, received: Annotated[tuple[Any, bytes], Depends(body_after_access)]
    ) -> AdminRequest[Any]:
        caller, raw = received
        origin = request_origin(request)
        key = _idempotency_key(request, raw, rules, origin)
        body = _check(request, raw, rules, caller, origin, record)
        return AdminRequest(
            caller=caller,
            origin=origin,
            body=body,
            query=dict(request.query_params),
            idempotency_key=key,
        )

    return checked_input


def _check(
    request: Request,
    raw: bytes,
    rules: InputRules,
    caller: AuthorisedCaller,
    origin: RequestOrigin,
    record: RecordRejection | None,
) -> Mapping[str, Any]:
    mutating = rules.body is not BodyRule.IGNORED
    if mutating and raw:
        _require_json_media_type(request, origin)
    if (
        mutating
        and not rules.idempotency_key_required
        and IDEMPOTENCY_KEY_HEADER in request.headers
    ):
        raise problem(
            ProblemCode.IDEMPOTENCY_NOT_SUPPORTED,
            400,
            "This endpoint does not accept an Idempotency-Key.",
            origin,
        )
    query = request.query_params.multi_items()
    query_fields = rules.query_fields
    if rules.agent_query_fields is not None and isinstance(caller, AgentContext):
        query_fields = rules.agent_query_fields
    decoded: Any = None
    body_error: dict[str, Any] | None = None
    if mutating and (raw or rules.body is BodyRule.JSON_OBJECT):
        decoded, body_error = _decode(raw)
    body_names = list(decoded) if isinstance(decoded, dict) else []
    forbidden = [
        (location, name)
        for location, names in (("body", body_names), ("query", [k for k, _ in query]))
        for name in names
        if name in SERVER_OWNED_FIELDS
        and not (location == "body" and name in rules.allowed_owned_fields)
        and not (location == "query" and name in query_fields)
        and not (location == "query" and name in rules.unknown_owned_query_fields)
    ]
    if forbidden:
        _record_forbidden(caller, sorted({name for _, name in forbidden}), origin, record)
        raise problem(
            ProblemCode.FORBIDDEN_FIELD,
            422,
            f"The request sets {len(forbidden)} field(s) that only the server sets.",
            origin,
            errors=[
                error_item([location, name], "This field is set by the server.", "forbidden_field")
                for location, name in forbidden
            ],
        )
    errors = _query_errors(query, query_fields)
    if body_error is not None:
        errors.insert(0, body_error)
    elif rules.body is BodyRule.EMPTY and raw:
        errors.insert(0, error_item(["body"], "This endpoint takes no body.", "body_not_allowed"))
    elif isinstance(decoded, dict):
        errors[:0] = [
            error_item(["body", name], "Must not be null.", "null_not_allowed")
            for name, value in decoded.items()
            if value is None and name not in rules.nullable_fields
        ]
    if errors:
        raise validation_error(origin, errors)
    # JSON_OBJECT always decoded an object to get here; OPTIONAL_JSON_OBJECT may have no body.
    takes_object = rules.body in (BodyRule.JSON_OBJECT, BodyRule.OPTIONAL_JSON_OBJECT)
    return decoded if takes_object and isinstance(decoded, dict) else {}


def _idempotency_key(
    request: Request, raw: bytes, rules: InputRules, origin: RequestOrigin
) -> str | None:
    """The required ``Idempotency-Key``, after the media type and before the body checks
    (API_SPEC §1.6 step 6). The value is never echoed or logged."""
    if not rules.idempotency_key_required:
        return None
    if raw:
        _require_json_media_type(request, origin)
    values = request.headers.getlist(IDEMPOTENCY_KEY_HEADER)
    if not values:
        raise problem(
            ProblemCode.IDEMPOTENCY_KEY_REQUIRED,
            400,
            "This endpoint requires an Idempotency-Key header.",
            origin,
        )
    try:
        if len(values) != 1:
            raise InvalidIdempotencyKeyError()
        return check_idempotency_key(values[0])
    except InvalidIdempotencyKeyError:
        raise problem(
            ProblemCode.INVALID_IDEMPOTENCY_KEY,
            400,
            "The Idempotency-Key must be sent once, as 1 to 128 characters from"
            " A-Z, a-z, 0-9, '.', '_', ':' and '-', and must not contain a credential.",
            origin,
        ) from None


def _require_json_media_type(request: Request, origin: RequestOrigin) -> None:
    values = request.headers.getlist("content-type")
    if len(values) != 1 or not _is_json_utf8(values[0]):
        raise problem(
            ProblemCode.UNSUPPORTED_MEDIA_TYPE,
            415,
            "The request body must be application/json (UTF-8).",
            origin,
        )


def _is_json_utf8(value: str) -> bool:
    media_type, *parameters = (part.strip() for part in value.split(";"))
    if media_type.lower() != _JSON_MEDIA_TYPE:
        return False
    for parameter in parameters:
        name, _, parameter_value = parameter.partition("=")
        if name.strip().lower() != "charset":
            return False
        if parameter_value.strip().strip('"').lower() not in ("utf-8", "utf8"):
            return False
    return True


class _DuplicateKeyError(ValueError):
    pass


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError
        result[key] = value
    return result


def _reject_constant(_: str) -> NoReturn:
    raise ValueError("NaN and Infinity are not JSON")


def _decode(raw: bytes) -> tuple[Any, dict[str, Any] | None]:
    """The decoded body, or an error item. Numbers with a fraction or exponent become
    ``Decimal``, never ``float`` (AGENTS.md "Money"); strict models then refuse them."""
    try:
        decoded = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_keys,
            parse_float=decimal.Decimal,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError:
        return None, error_item(["body"], "A field appears more than once.", "duplicate_key")
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, error_item(["body"], "The body is not valid UTF-8 JSON.", "json_invalid")
    if not isinstance(decoded, dict):
        return None, error_item(["body"], "The body must be a JSON object.", "object_type")
    return decoded, None


def _query_errors(
    query: list[tuple[str, str]], query_fields: frozenset[str]
) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    seen: set[str] = set()
    for name, _ in query:
        if name not in query_fields:
            # The name is caller input and is not echoed.
            errors.append(error_item(["query"], "Unknown query parameter.", "extra_forbidden"))
        elif name in seen:
            errors.append(
                error_item(["query", name], "The parameter appears more than once.", "duplicate")
            )
        seen.add(name)
    return errors


def _record_forbidden(
    caller: AuthorisedCaller,
    fields: list[str],
    origin: RequestOrigin,
    record: RecordRejection | None,
) -> None:
    if record is None:
        # Not reachable with a real caller: without identity wiring the access dependency
        # has already failed closed.
        logger.warning("request.rejected.not_recorded", extra={"fields": fields})
        return
    tenant_id = caller.tenant_id
    if tenant_id is not None:
        record.forbidden_fields(tenant_id, caller.actor, fields, origin)
    elif isinstance(caller, PlatformAdminContext | CurrentHumanContext):
        # A human with no membership (a platform admin, or any seeded human on GET
        # /v1/humans/me) has no tenant audit (ADR-073).
        record.forbidden_fields_without_tenant(caller.principal, origin)
    else:
        raise RuntimeError("a caller with no tenant is a human with a principal row")
