import { describe, expect, it } from "vitest";

import {
  auditFiltersFromSearchParams,
  auditHref,
  EMPTY_AUDIT_FILTERS,
  utcInputToWire,
  validateAuditFilters,
  wireToUtcInput,
} from "@/components/audit/filters";

const UUID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";

describe("validateAuditFilters", () => {
  it("accepts no filters and a full valid set", () => {
    expect(validateAuditFilters(EMPTY_AUDIT_FILTERS)).toEqual({});
    expect(
      validateAuditFilters({
        resourceType: "purchase_request",
        resourceId: UUID.toUpperCase(),
        action: "purchase_request.created",
        occurredFrom: "2026-12-18T00:00:00Z",
        occurredBefore: "2026-12-19T00:00:00.123456+05:30",
      }),
    ).toEqual({});
  });

  it("rejects a resource type outside the §19.2 list", () => {
    expect(
      validateAuditFilters({ ...EMPTY_AUDIT_FILTERS, resourceType: "purchase" }),
    ).toHaveProperty("resourceType");
  });

  it("rejects a resource ID without a type, and one that is not a UUID", () => {
    expect(validateAuditFilters({ ...EMPTY_AUDIT_FILTERS, resourceId: UUID }).resourceId).toMatch(
      /resource type before/,
    );
    expect(
      validateAuditFilters({ ...EMPTY_AUDIT_FILTERS, resourceType: "agent", resourceId: "abc" })
        .resourceId,
    ).toMatch(/UUID/);
  });

  it.each(["Approval.approved", "approval", "approval..approved", "a.b-c", `a.${"b".repeat(63)}`])(
    "rejects the action %s",
    (action) => {
      expect(validateAuditFilters({ ...EMPTY_AUDIT_FILTERS, action })).toHaveProperty("action");
    },
  );

  it("rejects timestamps without an offset or with more than microseconds", () => {
    expect(
      validateAuditFilters({ ...EMPTY_AUDIT_FILTERS, occurredFrom: "2026-12-18T00:00:00" }),
    ).toHaveProperty("occurredFrom");
    expect(
      validateAuditFilters({
        ...EMPTY_AUDIT_FILTERS,
        occurredBefore: "2026-12-18T00:00:00.1234567Z",
      }),
    ).toHaveProperty("occurredBefore");
  });

  it("requires From to be earlier than Before", () => {
    const errors = validateAuditFilters({
      ...EMPTY_AUDIT_FILTERS,
      occurredFrom: "2026-12-18T00:00:00Z",
      occurredBefore: "2026-12-18T00:00:00Z",
    });
    expect(errors.occurredBefore).toBe("Before must be later than From.");
  });
});

describe("URL form", () => {
  it("reads the §19.2 parameter names and the first of repeated values", () => {
    expect(
      auditFiltersFromSearchParams({ resource_type: ["agent", "tenant"], action: "agent.created" }),
    ).toEqual({ ...EMPTY_AUDIT_FILTERS, resourceType: "agent", action: "agent.created" });
  });

  it("writes only set filters", () => {
    expect(auditHref({})).toBe("/audit");
    expect(auditHref({ resourceType: "agent", resourceId: UUID, action: "" })).toBe(
      `/audit?resource_type=agent&resource_id=${UUID}`,
    );
  });
});

describe("UTC date-time inputs", () => {
  it("reads a wire timestamp as a UTC input value", () => {
    expect(wireToUtcInput("2026-12-18T15:30:00+05:30")).toBe("2026-12-18T10:00:00");
    expect(wireToUtcInput("")).toBe("");
    expect(wireToUtcInput("yesterday")).toBe("");
  });

  it("writes an input value as UTC", () => {
    expect(utcInputToWire("2026-12-18T10:00")).toBe("2026-12-18T10:00:00Z");
    expect(utcInputToWire("2026-12-18T10:00:05")).toBe("2026-12-18T10:00:05Z");
    expect(utcInputToWire("")).toBe("");
  });
});
