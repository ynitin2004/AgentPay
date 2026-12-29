import type { ApiClient } from "./client";
import { MalformedResponseError } from "./humans-me";
import type { operations } from "./schema";

/**
 * `GET /v1/audit-events` (API_SPEC §19.1–§19.3, ADR-167, ADR-169): the tenant's audit history.
 *
 * The query type and the call come from the generated schema. Rows are still checked at run
 * time and turned into the `AuditEvent` view below, because every value in a row is displayed
 * and an unchecked shape could put a non-string where text is expected.
 */

export interface AuditActor {
  /** `agent` | `human` | `operator` | `system`; clients tolerate types added later. */
  readonly actorType: string;
  readonly actorId: string | null;
}

export interface AuditEvent {
  readonly auditEventId: string;
  readonly occurredAt: string;
  readonly actor: AuditActor;
  /** Catalogue action; clients tolerate actions added later. */
  readonly action: string;
  readonly resourceType: string | null;
  readonly resourceId: string | null;
  readonly correlationId: string;
  /** Data to display, never instructions (§19.7). */
  readonly metadata: Readonly<Record<string, unknown>>;
}

export interface AuditEventPage {
  readonly events: readonly AuditEvent[];
  readonly nextCursor: string | null;
}

/** §19.2 query parameters; all optional. `resource_id` requires `resource_type`. */
export type AuditEventQuery = NonNullable<
  operations["list_audit_events_v1_audit_events_get"]["parameters"]["query"]
>;

export type AuditResourceType = NonNullable<AuditEventQuery["resource_type"]>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringOrNull(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

export function parseAuditEvent(value: unknown): AuditEvent | null {
  if (!isRecord(value) || !isRecord(value["actor"]) || !isRecord(value["metadata"])) {
    return null;
  }
  const actor = value["actor"];
  const id = value["audit_event_id"];
  const occurredAt = value["occurred_at"];
  const action = value["action"];
  const resourceType = value["resource_type"];
  const resourceId = value["resource_id"];
  const correlationId = value["correlation_id"];
  const actorType = actor["actor_type"];
  const actorId = actor["actor_id"];
  if (
    typeof id !== "string" ||
    typeof occurredAt !== "string" ||
    typeof action !== "string" ||
    !isStringOrNull(resourceType) ||
    !isStringOrNull(resourceId) ||
    typeof correlationId !== "string" ||
    typeof actorType !== "string" ||
    !isStringOrNull(actorId)
  ) {
    return null;
  }
  return {
    auditEventId: id,
    occurredAt,
    actor: { actorType, actorId },
    action,
    resourceType,
    resourceId,
    correlationId,
    metadata: value["metadata"],
  };
}

export function parseAuditEventPage(body: unknown): AuditEventPage | null {
  if (!isRecord(body) || !Array.isArray(body["data"])) {
    return null;
  }
  const nextCursor = body["next_cursor"];
  if (!isStringOrNull(nextCursor)) {
    return null;
  }
  const events: AuditEvent[] = [];
  for (const item of body["data"]) {
    const event = parseAuditEvent(item);
    if (event === null) {
      return null;
    }
    events.push(event);
  }
  return { events, nextCursor };
}

/** Rejects with `ApiError` for a non-2xx answer and `MalformedResponseError` for a bad body. */
export async function listAuditEvents(
  api: ApiClient,
  query: AuditEventQuery,
): Promise<AuditEventPage> {
  const defined = Object.fromEntries(
    Object.entries(query).filter(([, value]) => value !== undefined && value !== ""),
  ) as AuditEventQuery;
  const { data } = await api.GET("/v1/audit-events", { params: { query: defined } });
  const page = parseAuditEventPage(data);
  if (page === null) {
    throw new MalformedResponseError();
  }
  return page;
}

/** §19.2: the values `audit_events_resource_type_valid` admits, in the generated union's order. */
export const AUDIT_RESOURCE_TYPES: readonly AuditResourceType[] = [
  "tenant",
  "agent",
  "agent_credential",
  "tenant_membership",
  "policy_version",
  "purchase_request",
  "spending_reservation",
  "authorization_grant",
  "execution_attempt",
  "webhook_endpoint",
];

/**
 * §19.1a set *A*: what an approver-only caller can read. The console uses it only to choose which
 * filter values to offer (ADR-171 (3)); the API applies the restriction itself on every page.
 */
export const APPROVER_AUDIT_RESOURCE_TYPES: readonly AuditResourceType[] = [
  "purchase_request",
  "spending_reservation",
];

export function isAuditResourceType(value: string): value is AuditResourceType {
  return (AUDIT_RESOURCE_TYPES as readonly string[]).includes(value);
}

/** The resource types worth offering in the audit filter for these roles (cosmetic). */
export function auditResourceTypesFor(roles: readonly string[]): readonly AuditResourceType[] {
  return roles.includes("tenant_admin") ? AUDIT_RESOURCE_TYPES : APPROVER_AUDIT_RESOURCE_TYPES;
}
