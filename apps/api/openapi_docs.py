"""OpenAPI declarations for the input routes read themselves (``apps.api.request_input``).

No route declares a FastAPI body, query or header parameter: FastAPI would parse them before the
access dependency runs and answer with its own error shape, and this API reads input only after
the caller is authorised and refuses it with its own problem codes (API_SPEC §1.6). Without a
declaration the generated document would leave that input out, and the console's typed client
(M7-03) could not type it. These helpers describe it for the document only, through a route's
``openapi_extra``; nothing here parses or checks a request, so runtime behaviour does not depend
on them.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from enum import StrEnum
from typing import Any

from pydantic import BaseModel

_JSON_MEDIA_TYPE = "application/json"
_DEFS_PREFIX = "#/$defs/"


def query_parameter(name: str, schema: Mapping[str, Any], description: str) -> dict[str, Any]:
    """An optional query parameter (every query parameter of this API is optional)."""
    return {
        "name": name,
        "in": "query",
        "required": False,
        "description": description,
        "schema": dict(schema),
    }


def enum_query_parameter(name: str, values: type[StrEnum], description: str) -> dict[str, Any]:
    return query_parameter(
        name, {"type": "string", "enum": [member.value for member in values]}, description
    )


def uuid_query_parameter(name: str, description: str) -> dict[str, Any]:
    return query_parameter(name, {"type": "string", "format": "uuid"}, description)


def limit_parameter(*, minimum: int, maximum: int, default: int) -> dict[str, Any]:
    """``limit`` with the bounds and default the route's own check uses."""
    return query_parameter(
        "limit",
        {"type": "integer", "minimum": minimum, "maximum": maximum, "default": default},
        "Page size. Digits only.",
    )


def cursor_parameter() -> dict[str, Any]:
    return query_parameter(
        "cursor",
        {"type": "string"},
        "Opaque `next_cursor` of the previous page, sent with the same filters"
        " (else `400 invalid_cursor`).",
    )


def idempotency_key_header() -> dict[str, Any]:
    """The required ``Idempotency-Key`` (API_SPEC §5.2): sent once, 1-128 of
    ``[A-Za-z0-9._:-]``, never containing ``agp_`` or ``grt_`` in any letter case."""
    return {
        "name": "Idempotency-Key",
        "in": "header",
        "required": True,
        "description": "Sent exactly once; 1-128 characters from A-Z, a-z, 0-9, '.', '_', ':'"
        " and '-'; must not contain `agp_` or `grt_` in any letter case.",
        "schema": {"type": "string", "pattern": "^[A-Za-z0-9._:-]{1,128}$"},
    }


def json_request_body(
    model: type[BaseModel], *, required: bool, nullable_fields: Iterable[str] = ()
) -> dict[str, Any]:
    """The JSON body ``model`` validates, inlined (it is not a registered component).

    A top-level ``null`` is refused before the model runs unless the endpoint allows it for
    that member (``InputRules.nullable_fields``), so ``null`` is removed from every other
    top-level member: an optional member is omitted, never ``null``.
    """
    schema = _inline_defs(model.model_json_schema(mode="validation"))
    nullable = frozenset(nullable_fields)
    properties: dict[str, Any] = schema.get("properties", {})
    for name, member in properties.items():
        if name not in nullable:
            properties[name] = _without_null(member)
    return {"required": required, "content": {_JSON_MEDIA_TYPE: {"schema": schema}}}


def openapi_input(
    *,
    parameters: Iterable[Mapping[str, Any]] = (),
    request_body: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The ``openapi_extra`` of a route; FastAPI appends ``parameters`` to the path ones."""
    extra: dict[str, Any] = {}
    listed = [dict(parameter) for parameter in parameters]
    if listed:
        extra["parameters"] = listed
    if request_body is not None:
        extra["requestBody"] = dict(request_body)
    return extra


def _inline_defs(schema: dict[str, Any]) -> dict[str, Any]:
    """``schema`` with every ``#/$defs/...`` reference replaced by its definition: such a
    reference would point at the root of the OpenAPI document, not of this schema."""
    definitions: dict[str, Any] = schema.pop("$defs", {})

    def resolve(node: Any) -> Any:
        if isinstance(node, dict):
            reference = node.get("$ref")
            if isinstance(reference, str) and reference.startswith(_DEFS_PREFIX):
                target = copy.deepcopy(definitions[reference.removeprefix(_DEFS_PREFIX)])
                siblings = {key: value for key, value in node.items() if key != "$ref"}
                return resolve({**target, **siblings})
            return {key: resolve(value) for key, value in node.items()}
        if isinstance(node, list):
            return [resolve(item) for item in node]
        return node

    resolved: dict[str, Any] = resolve(schema)
    return resolved


def _without_null(member: dict[str, Any]) -> dict[str, Any]:
    branches = member.get("anyOf")
    if not isinstance(branches, list):
        return member
    kept = [branch for branch in branches if branch != {"type": "null"}]
    if len(kept) == len(branches):
        return member
    rest = {key: value for key, value in member.items() if key != "anyOf"}
    if rest.get("default", ...) is None:
        del rest["default"]
    if len(kept) == 1:
        return {**kept[0], **rest}
    return {**rest, "anyOf": kept}
