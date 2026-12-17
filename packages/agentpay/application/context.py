"""Who is calling a use case, and from which HTTP request. Built from the authenticated
principal and the server-reported request, never from request-body fields."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from agentpay.audit.records import Actor


@dataclass(frozen=True, slots=True)
class RequestOrigin:
    """The HTTP request columns of a rejection record (DATA_MODEL §3.7, §11.2).

    The API builds it from the ASGI scope: ``path`` already normalised by
    ``agentpay.audit.records.normalise_request_path`` and ``client_address`` by
    ``client_address_from_peer`` (ADR-068), so neither can stop the record; ``route`` is the
    matched route template, which ``access.denied`` stores as ``path`` (DATA_MODEL §11.1).
    """

    method: str
    path: str
    route: str
    client_address: str | None
    correlation_id: str


@dataclass(frozen=True, slots=True)
class AdminContext:
    """The caller's tenant (from its server-side membership), its audit actor, and the request's
    correlation ID. Never built from request-body fields (ADR-014, ADR-056)."""

    tenant_id: uuid.UUID
    actor: Actor
    correlation_id: str
