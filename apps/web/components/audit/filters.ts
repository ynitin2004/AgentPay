import { isAuditResourceType, type AuditEventQuery } from "@/lib/api/audit-events";

/**
 * The audit timeline's filters (CONSOLE §6.8, API_SPEC §19.2) in wire form; an empty string means
 * "not set". They live in the page URL, so a filtered timeline can be linked to (the agent detail
 * and purchase detail screens do), and a typed URL is checked like a submitted form.
 */
export interface AuditFilterValues {
  readonly resourceType: string;
  readonly resourceId: string;
  readonly action: string;
  readonly occurredFrom: string;
  readonly occurredBefore: string;
}

export type AuditFilterField = keyof AuditFilterValues;
export type AuditFilterErrors = Partial<Record<AuditFilterField, string>>;

export const EMPTY_AUDIT_FILTERS: AuditFilterValues = {
  resourceType: "",
  resourceId: "",
  action: "",
  occurredFrom: "",
  occurredBefore: "",
};

const PARAMS: Readonly<Record<AuditFilterField, string>> = {
  resourceType: "resource_type",
  resourceId: "resource_id",
  action: "action",
  occurredFrom: "occurred_from",
  occurredBefore: "occurred_before",
};

const FIELDS = Object.keys(PARAMS) as AuditFilterField[];

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ACTION = /^[a-z][a-z_]*(\.[a-z][a-z_]*)+$/;
const MAX_ACTION_LENGTH = 64;
/** §19.2: RFC 3339 with an explicit offset and at most microsecond precision. */
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$/;

type SearchParams = Readonly<Record<string, string | readonly string[] | undefined>>;

function first(value: string | readonly string[] | undefined): string {
  if (value === undefined) {
    return "";
  }
  return typeof value === "string" ? value : (value[0] ?? "");
}

export function auditFiltersFromSearchParams(params: SearchParams): AuditFilterValues {
  return {
    resourceType: first(params[PARAMS.resourceType]),
    resourceId: first(params[PARAMS.resourceId]),
    action: first(params[PARAMS.action]),
    occurredFrom: first(params[PARAMS.occurredFrom]),
    occurredBefore: first(params[PARAMS.occurredBefore]),
  };
}

/** The `/audit` URL for these filters; unset filters are left out. */
export function auditHref(filters: Partial<AuditFilterValues>): string {
  const search = new URLSearchParams();
  for (const field of FIELDS) {
    const value = filters[field] ?? "";
    if (value !== "") {
      search.set(PARAMS[field], value);
    }
  }
  const query = search.toString();
  return query === "" ? "/audit" : `/audit?${query}`;
}

/**
 * The generated §19.2 query for validated filters (`validateAuditFilters` returned no errors);
 * unset filters are left out.
 */
export function auditQueryFor(filters: AuditFilterValues): AuditEventQuery {
  const query: { -readonly [K in keyof AuditEventQuery]: AuditEventQuery[K] } = {};
  if (isAuditResourceType(filters.resourceType)) {
    query.resource_type = filters.resourceType;
  }
  if (filters.resourceId !== "") {
    query.resource_id = filters.resourceId;
  }
  if (filters.action !== "") {
    query.action = filters.action;
  }
  if (filters.occurredFrom !== "") {
    query.occurred_from = filters.occurredFrom;
  }
  if (filters.occurredBefore !== "") {
    query.occurred_before = filters.occurredBefore;
  }
  return query;
}

function validTimestamp(value: string): boolean {
  return TIMESTAMP.test(value) && !Number.isNaN(new Date(value).getTime());
}

/**
 * The §19.2 rules the console can check before any call, with the message shown next to each
 * field (CONSOLE §6.8). The API checks them again; these only save a round trip.
 */
export function validateAuditFilters(filters: AuditFilterValues): AuditFilterErrors {
  const errors: AuditFilterErrors = {};
  if (filters.resourceType !== "" && !isAuditResourceType(filters.resourceType)) {
    errors.resourceType = "Choose a resource type from the list.";
  }
  if (filters.resourceId !== "") {
    if (filters.resourceType === "") {
      errors.resourceId = "Choose a resource type before entering a resource ID.";
    } else if (!UUID.test(filters.resourceId)) {
      errors.resourceId =
        "Enter the resource ID as a UUID, for example 8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24.";
    }
  }
  if (
    filters.action !== "" &&
    (filters.action.length > MAX_ACTION_LENGTH || !ACTION.test(filters.action))
  ) {
    errors.action =
      "Enter one action such as purchase_request.created: lower-case words joined by dots, at most 64 characters.";
  }
  if (filters.occurredFrom !== "" && !validTimestamp(filters.occurredFrom)) {
    errors.occurredFrom = "Enter a date and time in UTC.";
  }
  if (filters.occurredBefore !== "" && !validTimestamp(filters.occurredBefore)) {
    errors.occurredBefore = "Enter a date and time in UTC.";
  }
  if (
    errors.occurredFrom === undefined &&
    errors.occurredBefore === undefined &&
    filters.occurredFrom !== "" &&
    filters.occurredBefore !== "" &&
    new Date(filters.occurredFrom).getTime() >= new Date(filters.occurredBefore).getTime()
  ) {
    errors.occurredBefore = "Before must be later than From.";
  }
  return errors;
}

/**
 * A wire timestamp as the value of a `datetime-local` input, read as UTC: `2026-12-18T10:00:00Z`
 * → `2026-12-18T10:00:00`. Empty, or not a timestamp, gives an empty input.
 */
export function wireToUtcInput(value: string): string {
  if (value === "" || !validTimestamp(value)) {
    return "";
  }
  return new Date(value).toISOString().slice(0, 19);
}

/**
 * A `datetime-local` value entered in UTC as a wire timestamp: `2026-12-18T10:00` →
 * `2026-12-18T10:00:00Z`. The input carries no zone; the field is labelled UTC.
 */
export function utcInputToWire(value: string): string {
  if (value === "") {
    return "";
  }
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value) ? `${value}:00Z` : `${value}Z`;
}
