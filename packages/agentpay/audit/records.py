"""Audit and security-event records (DATA_MODEL §3.6, §3.7, §11).

Each record checks the rules the database also checks, plus the metadata allow-list, so a
programming error fails here, in a unit test, rather than as a constraint violation.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import quote

from agentpay.audit.actions import (
    ACCESS_DENIED_REASONS,
    AUTH_REJECTED_REASONS,
    METADATA_KEYS,
    SERVER_OWNED_FIELDS,
    AuditAction,
    ResourceType,
)
from agentpay.domain.credential_marker import contains_plain_secret_prefix
from agentpay.domain.principals import ActorType

_CORRELATION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)
_ACTORS_WITHOUT_ID = frozenset({ActorType.OPERATOR, ActorType.SYSTEM})
"""Mirrors ``audit_events_actor_id_matches_type`` (ADR-096). Neither is a principal that
authenticated, so neither can be a security-event principal."""


def _require_aware(value: datetime, what: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{what} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{what} must carry a timezone")


def _require_correlation_id(value: str) -> None:
    # The messages never echo the value: a refused one may be a credential.
    if not isinstance(value, str) or _CORRELATION_ID.fullmatch(value) is None:
        raise ValueError("correlation_id does not match the API pattern")
    if contains_plain_secret_prefix(value):
        raise ValueError(
            "correlation_id must not contain an agent credential prefix, a grant token prefix or a"
            " webhook secret prefix"
        )


def audit_timestamp(value: datetime) -> str:
    """RFC 3339 in UTC with microseconds and ``Z``, as the API writes timestamps (API_SPEC §1.1)."""
    _require_aware(value, "timestamp")
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True, slots=True)
class Actor:
    """Who performed an action. Only the operator (the CLI, ADR-064) and the system (a
    background job, ADR-096) have no ID."""

    actor_type: ActorType
    actor_id: uuid.UUID | None

    def __post_init__(self) -> None:
        if (self.actor_type in _ACTORS_WITHOUT_ID) != (self.actor_id is None):
            raise ValueError(
                "an actor ID is required exactly when the actor is not the operator or the system"
            )

    @classmethod
    def agent(cls, agent_id: uuid.UUID) -> Actor:
        return cls(ActorType.AGENT, agent_id)

    @classmethod
    def human(cls, human_principal_id: uuid.UUID) -> Actor:
        return cls(ActorType.HUMAN, human_principal_id)

    @classmethod
    def operator(cls) -> Actor:
        return cls(ActorType.OPERATOR, None)

    @classmethod
    def system(cls) -> Actor:
        return cls(ActorType.SYSTEM, None)


def _require_plain_json(value: Any, path: str) -> None:
    """Allow only JSON values that round-trip exactly: no floats, bytes, or other objects.

    A ``Secret`` (or anything else not listed) is rejected, so a secret cannot reach an audit
    row even through a nested value.
    """
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, list | tuple):
        for index, item in enumerate(value):
            _require_plain_json(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"metadata {path} has a non-string key")
            _require_plain_json(item, f"{path}.{key}")
        return
    raise ValueError(f"metadata {path} is not a plain JSON value")


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One ``audit_events`` row. Written in the same transaction as the change it describes."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    created_at: datetime
    actor: Actor
    action: AuditAction
    resource_type: ResourceType | None
    resource_id: uuid.UUID | None
    correlation_id: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_aware(self.created_at, "created_at")
        _require_correlation_id(self.correlation_id)
        unexpected = set(self.metadata) - METADATA_KEYS[self.action]
        if unexpected:
            raise ValueError(
                f"metadata keys {sorted(unexpected)} are not allowed for {self.action}"
            )
        _require_plain_json(dict(self.metadata), "metadata")
        if (
            self.action is AuditAction.AUTH_REJECTED
            and self.metadata.get("reason") not in AUTH_REJECTED_REASONS
        ):
            raise ValueError(
                f"auth.rejected records only {sorted(AUTH_REJECTED_REASONS)}; a failure without "
                "proven possession is a security event"
            )
        if self.action is AuditAction.ACCESS_DENIED:
            self._check_access_denied_reason()
        if self.action is AuditAction.REQUEST_REJECTED:
            self._check_forbidden_fields()
        if self.action is AuditAction.RESOURCE_NOT_FOUND:
            self._check_not_found_resource()

    def _check_access_denied_reason(self) -> None:
        reason = self.metadata.get("reason")
        if not isinstance(reason, str) or reason not in ACCESS_DENIED_REASONS:
            raise ValueError(
                f"access.denied records only {sorted(ACCESS_DENIED_REASONS)}; an authentication "
                "failure without a proven tenant is a security event"
            )

    def _check_forbidden_fields(self) -> None:
        # Messages never echo the names: a refused one came from the caller.
        fields = self.metadata.get("forbidden_fields")
        if not isinstance(fields, list | tuple) or not fields:
            raise ValueError("request.rejected needs a non-empty forbidden_fields list")
        if any(not isinstance(name, str) or name not in SERVER_OWNED_FIELDS for name in fields):
            raise ValueError("request.rejected records only server-owned field names")
        if len(set(fields)) != len(fields):
            raise ValueError("request.rejected records each field name once")

    def _check_not_found_resource(self) -> None:
        valid = self.metadata.get("requested_id_valid")
        if not isinstance(valid, bool):
            raise ValueError("resource.not_found needs requested_id_valid as a boolean")
        named = self.resource_type is not None and self.resource_id is not None
        unnamed = self.resource_type is None and self.resource_id is None
        if (valid and not named) or (not valid and not unnamed):
            raise ValueError(
                "resource.not_found names its resource exactly when the requested ID is valid"
            )


class SecurityEventReason(StrEnum):
    """Closed set, mirrored by ``security_events_reason_valid`` (DATA_MODEL §11.2)."""

    MISSING_AUTHORIZATION = "missing_authorization"
    MALFORMED_AUTHORIZATION = "malformed_authorization"
    MALFORMED_CREDENTIAL = "malformed_credential"
    UNKNOWN_CREDENTIAL = "unknown_credential"
    # S105/B105: reason codes whose names contain "secret", not secret values.
    SECRET_MISMATCH = "secret_mismatch"  # noqa: S105  # nosec B105
    SECRET_UNVERIFIABLE = "secret_unverifiable"  # noqa: S105  # nosec B105
    JWT_MALFORMED = "jwt_malformed"
    JWT_ALGORITHM = "jwt_algorithm"
    JWT_SIGNATURE = "jwt_signature"
    JWT_ISSUER = "jwt_issuer"
    JWT_AUDIENCE = "jwt_audience"
    JWT_NOT_YET_VALID = "jwt_not_yet_valid"
    JWT_CLAIMS = "jwt_claims"
    JWT_EXPIRED = "jwt_expired"
    PRINCIPAL_TYPE_NOT_ALLOWED = "principal_type_not_allowed"
    INSUFFICIENT_ROLE = "insufficient_role"
    PLATFORM_ADMIN_GRANTED = "platform_admin_granted"
    PLATFORM_ADMIN_REVOKED = "platform_admin_revoked"
    FORBIDDEN_FIELD = "forbidden_field"
    """R18 by a human with no tenant (ADR-073)."""


@dataclass(frozen=True, slots=True)
class SecurityEventColumns:
    """The columns a reason fills besides the common ones (DATA_MODEL §11.2). Every column
    not named here must be empty, so a caller cannot widen what a row stores."""

    principal_type: ActorType | None
    credential_id: bool
    """The parsed ``agp_<credential_id>`` prefix: the most of a presented credential kept."""
    human: bool
    """``human_issuer`` and ``human_subject``, only from a verified token or the CLI."""
    request: bool
    """HTTP events: ``request_method`` and ``request_path`` required, ``client_address``
    when the server knows the socket peer. CLI events have no request columns."""


# principal_type is a function of the reason (ADR-067): agent for every reason about an agp_
# value, human for every reason about a human, null only for R1 and R2, where no value reached
# either verifier.
_HTTP = SecurityEventColumns(None, credential_id=False, human=False, request=True)
_AGENT_VALUE = SecurityEventColumns(ActorType.AGENT, credential_id=False, human=False, request=True)
_AGENT_CREDENTIAL = SecurityEventColumns(
    ActorType.AGENT, credential_id=True, human=False, request=True
)
_JWT = SecurityEventColumns(ActorType.HUMAN, credential_id=False, human=False, request=True)
_TENANTLESS_HUMAN = SecurityEventColumns(
    ActorType.HUMAN, credential_id=False, human=True, request=True
)
_CLI = SecurityEventColumns(ActorType.HUMAN, credential_id=False, human=True, request=False)

SECURITY_EVENT_COLUMNS: dict[SecurityEventReason, SecurityEventColumns] = {
    SecurityEventReason.MISSING_AUTHORIZATION: _HTTP,
    SecurityEventReason.MALFORMED_AUTHORIZATION: _HTTP,
    SecurityEventReason.MALFORMED_CREDENTIAL: _AGENT_VALUE,
    SecurityEventReason.UNKNOWN_CREDENTIAL: _AGENT_CREDENTIAL,
    SecurityEventReason.SECRET_MISMATCH: _AGENT_CREDENTIAL,
    SecurityEventReason.SECRET_UNVERIFIABLE: _AGENT_CREDENTIAL,
    SecurityEventReason.JWT_MALFORMED: _JWT,
    SecurityEventReason.JWT_ALGORITHM: _JWT,
    SecurityEventReason.JWT_SIGNATURE: _JWT,
    SecurityEventReason.JWT_ISSUER: _JWT,
    SecurityEventReason.JWT_AUDIENCE: _JWT,
    SecurityEventReason.JWT_NOT_YET_VALID: _JWT,
    SecurityEventReason.JWT_CLAIMS: _JWT,
    SecurityEventReason.JWT_EXPIRED: _JWT,
    SecurityEventReason.PRINCIPAL_TYPE_NOT_ALLOWED: _TENANTLESS_HUMAN,
    SecurityEventReason.INSUFFICIENT_ROLE: _TENANTLESS_HUMAN,
    SecurityEventReason.PLATFORM_ADMIN_GRANTED: _CLI,
    SecurityEventReason.PLATFORM_ADMIN_REVOKED: _CLI,
    # No field names: the table has no metadata column (ADR-073).
    SecurityEventReason.FORBIDDEN_FIELD: _TENANTLESS_HUMAN,
}

_REQUEST_METHOD = re.compile(r"[A-Z]{1,16}", re.ASCII)
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")
MAX_REQUEST_PATH_LENGTH = 2048
MAX_HUMAN_IDENTIFIER_LENGTH = 255


def _require_text(value: object, column: str) -> None:
    # A Secret is not a str, so it is refused here before any text rule looks at it.
    if value is not None and not isinstance(value, str):
        raise TypeError(f"{column} must be text")


def _check_request_path(path: str) -> None:
    if not path.startswith("/"):
        raise ValueError("request_path must be a path starting with '/'")
    if len(path) > MAX_REQUEST_PATH_LENGTH:
        raise ValueError(f"request_path is longer than {MAX_REQUEST_PATH_LENGTH} characters")
    # Query strings carry tokens in the wild (access_token=...); the raw path has no '?'.
    if "?" in path:
        raise ValueError("request_path must not include a query string")
    if _CONTROL_CHARACTER.search(path):
        raise ValueError("request_path must not contain control characters")
    # ADR-072 (4), ADR-120; the message never echoes the path, which may hold a secret.
    if contains_plain_secret_prefix(path):
        raise ValueError(
            "request_path must not contain an agent credential prefix, a grant token prefix or a"
            " webhook secret prefix"
        )


def _check_client_address(address: str) -> None:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError("client_address must be an IPv4 or IPv6 address") from None
    # PostgreSQL inet has no zone index; "fe80::1%eth0" would fail the insert.
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.scope_id is not None:
        raise ValueError("client_address must not carry an IPv6 zone index")


# RFC 3986 pchar characters that are not percent-escapes, plus the segment separator. Every
# other character (including '%', '?', '#', controls, spaces and non-ASCII) is percent-encoded.
_PATH_SAFE = "/:@!$&'()*+,;=-._~"

# ADR-072, ADR-120, ADR-180: ``agp_``, ``grt_`` or ``whsec_`` and the longest base64url run
# after it. The optional ``%X`` takes an escape whose second hex digit is the run's ``a``
# (decoded LF + ``gp_`` is ``%0Agp_``), so no '%' is left without its two digits; ``g`` and
# ``w`` are never hex digits, so it never applies to ``grt_`` or ``whsec_``. The possessive
# quantifier keeps the scan linear.
_CREDENTIAL_RUN = re.compile(
    r"(?:%[0-9A-F])?(?:agp|grt|whsec)_[A-Za-z0-9_-]*+", re.IGNORECASE | re.ASCII
)
REDACTED_MARKER = "[REDACTED]"
"""Replaces a credential run. The encoder always escapes '[' and ']', so a literal '[' in a
stored path is this marker and a client can neither forge nor hide one."""


def normalise_request_path(path: object) -> str:
    """The ``request_path`` column value for a request path as the ASGI server decoded it.

    QA-M1-18-5: servers percent-decode the path, so a client can put ``?``, ``#``, NUL or other
    control characters into it, or make it longer than the column allows. Rejecting such a path
    would let a client keep its failures out of ``security_events``. Instead, in this order
    (DATA_MODEL §3.7 "Request path redaction"):

    1. The decoded path is percent-encoded again (UTF-8; '%' itself becomes ``%25``, so an
       unredacted result maps back to one decoded path) and given a leading ``/`` if it lacks
       one. A lone surrogate, which UTF-8 cannot encode, becomes ``%3F``.
    2. Every ``agp_``, ``grt_`` or ``whsec_`` run is replaced by ``[REDACTED]`` (ADR-072,
       QA-M1-05-1, ADR-120, ADR-180). After encoding, because ASCII letters and ``_`` are never
       escaped, and runs that only appear once encoded are caught too.
    3. The result is cut to 2,048 characters without splitting a marker or an escape;
       redaction can lengthen a path, so the limit comes last.

    The result always passes ``_check_request_path``.
    """
    text = path if isinstance(path, str) else ""
    encoded = quote(text, safe=_PATH_SAFE, encoding="utf-8", errors="replace")
    if not encoded.startswith("/"):
        encoded = "/" + encoded
    redacted = _CREDENTIAL_RUN.sub(REDACTED_MARKER, encoded)
    if len(redacted) <= MAX_REQUEST_PATH_LENGTH:
        return redacted
    cut = redacted[:MAX_REQUEST_PATH_LENGTH]
    marker = cut.rfind("[")
    if marker != -1 and cut.find("]", marker) == -1:
        return cut[:marker]
    escape = cut.rfind("%", MAX_REQUEST_PATH_LENGTH - 2)
    if escape != -1:
        return cut[:escape]
    return cut


def client_address_from_peer(host: object) -> str | None:
    """The ``client_address`` column value for the ASGI ``scope["client"]`` host (ADR-068).

    An IPv4 or IPv6 address, after dropping an IPv6 zone index (``%eth0``), which PostgreSQL
    ``inet`` cannot hold; ``None`` for anything else (no peer, a Unix socket path, Starlette's
    ``testclient``). Never raises: a missing address must not stop the row or the count.
    """
    if not isinstance(host, str):
        return None
    address, zone_separator, _ = host.partition("%")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if zone_separator and not isinstance(parsed, ipaddress.IPv6Address):
        return None
    return str(parsed)


@dataclass(frozen=True, slots=True)
class SecurityEventRecord:
    """One ``security_events`` row (ADR-058, ADR-064).

    Checks the database's column rules and the per-reason column table (DATA_MODEL §11.2).
    There is no column for a secret, token, hash, or presented credential; the text columns
    accept ``str`` only, so a ``Secret`` cannot be stored by mistake.
    """

    id: uuid.UUID
    created_at: datetime
    reason: SecurityEventReason
    correlation_id: str
    principal_type: ActorType | None = None
    credential_id: uuid.UUID | None = None
    human_issuer: str | None = None
    human_subject: str | None = None
    request_method: str | None = None
    request_path: str | None = None
    client_address: str | None = None

    def __post_init__(self) -> None:
        self._check_types()
        _require_aware(self.created_at, "created_at")
        _require_correlation_id(self.correlation_id)
        if self.principal_type in _ACTORS_WITHOUT_ID:
            raise ValueError("a security event principal is an agent or a human")
        if (self.human_issuer is None) != (self.human_subject is None):
            raise ValueError("human issuer and subject are recorded together or not at all")
        for column in (
            "human_issuer",
            "human_subject",
            "request_method",
            "request_path",
            "client_address",
        ):
            _require_text(getattr(self, column), column)
        self._check_values()
        self._check_columns_for_reason()

    def _check_types(self) -> None:
        # QA-M1-18-2: a str here (even a presented credential) would reach the driver, whose
        # error text quotes it. The messages name the column only, never the value.
        if not isinstance(self.id, uuid.UUID):
            raise TypeError("id must be a UUID")
        if not isinstance(self.reason, SecurityEventReason):
            raise TypeError("reason must be a SecurityEventReason")
        if self.credential_id is not None and not isinstance(self.credential_id, uuid.UUID):
            raise TypeError("credential_id must be a UUID")
        if self.principal_type is not None and not isinstance(self.principal_type, ActorType):
            raise TypeError("principal_type must be an ActorType")

    def _check_values(self) -> None:
        for column, value in (
            ("human_issuer", self.human_issuer),
            ("human_subject", self.human_subject),
        ):
            if value is not None and len(value) > MAX_HUMAN_IDENTIFIER_LENGTH:
                raise ValueError(
                    f"{column} is longer than {MAX_HUMAN_IDENTIFIER_LENGTH} characters"
                )
        if (
            self.request_method is not None
            and _REQUEST_METHOD.fullmatch(self.request_method) is None
        ):
            raise ValueError("request_method must be 1 to 16 upper-case ASCII letters")
        if self.request_path is not None:
            _check_request_path(self.request_path)
        if self.client_address is not None:
            _check_client_address(self.client_address)

    def _check_columns_for_reason(self) -> None:
        expected = SECURITY_EVENT_COLUMNS[self.reason]
        problems: list[str] = []
        if self.principal_type is not expected.principal_type:
            problems.append(f"principal_type must be {expected.principal_type}")
        if (self.credential_id is not None) != expected.credential_id:
            problems.append(
                "credential_id " + ("is required" if expected.credential_id else "must be empty")
            )
        if (self.human_issuer is not None) != expected.human:
            problems.append("the human " + ("is required" if expected.human else "must be empty"))
        if expected.request:
            if self.request_method is None or self.request_path is None:
                problems.append("request_method and request_path are required")
        elif not (
            self.request_method is None
            and self.request_path is None
            and self.client_address is None
        ):
            problems.append("request columns must be empty")
        if problems:
            raise ValueError(f"security event {self.reason}: " + "; ".join(problems))
