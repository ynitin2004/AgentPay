"""List the caller's tenant audit history, newest first, by keyset (API_SPEC §19, ADR-167,
ADR-169; DATA_MODEL §21.2).

Tenant and roles come from the verified principal on every page, never from the cursor or the
query (ADR-065). A caller holding ``tenant_admin`` reads every row of its tenant. A caller
holding only ``approver`` reads only rows whose resource type is in
``APPROVER_AUDIT_RESOURCE_TYPES``: with no ``resource_type`` filter the set is passed to the
reader as a predicate of its one statement (never applied to a page after reading, which
would give short pages); a ``resource_type`` outside the set is refused before any read
(``AuditScopeRefusedError``, API_SPEC §19.1a). Each row's ``metadata`` is reduced to the read
allow-list of its action here, not in the router or the repository (ADR-169 (3)).

The position is a decoded ``(occurred_at, audit_event_id)`` pair; the opaque cursor and its
filter binding belong to the HTTP layer.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from agentpay.application.repositories import AuditEventReader
from agentpay.audit.actions import (
    APPROVER_AUDIT_RESOURCE_TYPES,
    ResourceType,
    is_valid_action_filter,
    visible_metadata,
)
from agentpay.audit.records import Actor
from agentpay.identity.principals import HumanPrincipal, Role

MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 50


class InvalidAuditFilterError(ValueError):
    """A filter breaks an API_SPEC §19.2 rule (``422 validation_error``). ``field`` names the
    query parameter; the message never quotes the value."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


class AuditScopeRefusedError(Exception):
    """An approver-only caller asked for a ``resource_type`` outside its set (API_SPEC
    §19.1a): ``403 insufficient_role`` with ``required_role: tenant_admin``, recorded R14."""


@dataclass(frozen=True, slots=True)
class AuditReaderContext:
    """A human holding ``tenant_admin`` or ``approver`` in its own tenant, from the verified
    principal and its server-side membership only (ADR-056). Build it with ``of``.
    ``principal`` is kept so a §19.1a refusal is recorded against the same human."""

    tenant_id: uuid.UUID
    human_principal_id: uuid.UUID
    roles: frozenset[Role]
    correlation_id: str
    principal: HumanPrincipal

    @classmethod
    def of(cls, principal: HumanPrincipal, correlation_id: str) -> AuditReaderContext:
        """``ValueError`` unless the principal has a row, a tenant and one of the two roles;
        the API refuses such a caller first (R12, R14) and records it."""
        if (
            principal.human_principal_id is None
            or principal.tenant_id is None
            or not principal.roles & {Role.TENANT_ADMIN, Role.APPROVER}
        ):
            raise ValueError("an audit reader needs tenant_admin or approver in a tenant")
        return cls(
            tenant_id=principal.tenant_id,
            human_principal_id=principal.human_principal_id,
            roles=principal.roles,
            correlation_id=correlation_id,
            principal=principal,
        )

    @property
    def actor(self) -> Actor:
        return Actor.human(self.human_principal_id)

    @property
    def reads_every_row(self) -> bool:
        return Role.TENANT_ADMIN in self.roles


@dataclass(frozen=True, slots=True)
class AuditEventFilters:
    """The API_SPEC §19.2 filters, checked on construction. Timestamps are aware and the
    bounds half-open: ``occurred_from`` inclusive, ``occurred_before`` exclusive."""

    resource_type: ResourceType | None = None
    resource_id: uuid.UUID | None = None
    action: str | None = None
    occurred_from: datetime | None = None
    occurred_before: datetime | None = None

    def __post_init__(self) -> None:
        if self.resource_id is not None and self.resource_type is None:
            # A row's resource_id means nothing without its type (API_SPEC §19.2).
            raise InvalidAuditFilterError("resource_id", "Requires resource_type.")
        if self.action is not None and not is_valid_action_filter(self.action):
            raise InvalidAuditFilterError(
                "action", "Must be an action name of at most 64 characters, such as a.b."
            )
        for name, bound in (
            ("occurred_from", self.occurred_from),
            ("occurred_before", self.occurred_before),
        ):
            if bound is not None and bound.utcoffset() is None:
                raise InvalidAuditFilterError(name, "Must carry a UTC offset.")
        if (
            self.occurred_from is not None
            and self.occurred_before is not None
            and not self.occurred_from < self.occurred_before
        ):
            raise InvalidAuditFilterError("occurred_from", "Must be earlier than occurred_before.")


@dataclass(frozen=True, slots=True)
class AuditEventView:
    """One row as the API returns it (API_SPEC §19.3): no tenant, metadata already reduced."""

    audit_event_id: uuid.UUID
    occurred_at: datetime
    actor_type: str
    actor_id: uuid.UUID | None
    action: str
    resource_type: str | None
    resource_id: uuid.UUID | None
    correlation_id: str
    metadata: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class AuditEventPage:
    items: tuple[AuditEventView, ...]
    has_more: bool


def visible_resource_types(
    reader: AuditReaderContext, resource_type: ResourceType | None
) -> frozenset[ResourceType] | None:
    """The ADR-167 predicate for this request: ``None`` (every row) for a tenant admin, or
    when the approver's own filter is already inside its set; the set itself for an
    approver-only caller with no filter. ``AuditScopeRefusedError`` for an approver-only
    caller whose filter is outside the set."""
    if reader.reads_every_row:
        return None
    if resource_type is None:
        return APPROVER_AUDIT_RESOURCE_TYPES
    if resource_type in APPROVER_AUDIT_RESOURCE_TYPES:
        return None
    raise AuditScopeRefusedError()


class ListAuditEvents:
    def __init__(self, reader: AuditEventReader) -> None:
        self._reader = reader

    def __call__(
        self,
        reader: AuditReaderContext,
        filters: AuditEventFilters,
        *,
        after: tuple[datetime, uuid.UUID] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> AuditEventPage:
        if type(limit) is not int or not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
            raise ValueError(f"limit must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}")
        # Before any read: a refused caller learns nothing about the rows.
        visible = visible_resource_types(reader, filters.resource_type)
        # One extra row decides whether there is a next page.
        rows = self._reader.list_for_tenant(
            reader.tenant_id,
            visible_resource_types=visible,
            resource_type=filters.resource_type,
            resource_id=filters.resource_id,
            action=filters.action,
            occurred_from=filters.occurred_from,
            occurred_before=filters.occurred_before,
            after=after,
            limit=limit + 1,
        )
        return AuditEventPage(
            items=tuple(
                AuditEventView(
                    audit_event_id=row.id,
                    occurred_at=row.created_at,
                    actor_type=row.actor_type,
                    actor_id=row.actor_id,
                    action=row.action,
                    resource_type=row.resource_type,
                    resource_id=row.resource_id,
                    correlation_id=row.correlation_id,
                    metadata=visible_metadata(row.action, row.metadata),
                )
                for row in rows[:limit]
            ),
            has_more=len(rows) > limit,
        )
