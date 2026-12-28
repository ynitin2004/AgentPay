import { describe, expect, it } from "vitest";

import {
  APPROVER_AUDIT_RESOURCE_TYPES,
  AUDIT_RESOURCE_TYPES,
  auditResourceTypesFor,
  isAuditResourceType,
  listAuditEvents,
  parseAuditEventPage,
} from "@/lib/api/audit-events";
import { createApiClient } from "@/lib/api/client";
import { MalformedResponseError } from "@/lib/api/humans-me";
import { ApiError } from "@/lib/api/problem";

import { auditRow, page } from "./fixtures";

function clientAnswering(response: () => Response) {
  const requests: URL[] = [];
  const api = createApiClient({
    getToken: () => "test-token",
    baseUrl: "http://console.test",
    fetch: async (request) => {
      requests.push(new URL(request.url));
      return response();
    },
  });
  return { api, requests };
}

describe("parseAuditEventPage", () => {
  it("parses the §19.3 representation", () => {
    const parsed = parseAuditEventPage(
      page([auditRow({ actor: { actor_type: "system", actor_id: null } })], "c1"),
    );
    expect(parsed?.nextCursor).toBe("c1");
    expect(parsed?.events[0]).toMatchObject({
      action: "approval.approved",
      actor: { actorType: "system", actorId: null },
      resourceType: "purchase_request",
    });
  });

  it("accepts actor types, actions and metadata keys added later", () => {
    const parsed = parseAuditEventPage(
      page([
        auditRow({
          actor: { actor_type: "robot", actor_id: null },
          action: "future.thing_happened",
          metadata: { brand_new_key: { nested: [1, 2] } },
        }),
      ]),
    );
    expect(parsed?.events[0]?.actor.actorType).toBe("robot");
  });

  it("accepts rows that name no resource", () => {
    const parsed = parseAuditEventPage(
      page([auditRow({ action: "access.denied", resource_type: null, resource_id: null })]),
    );
    expect(parsed?.events[0]?.resourceType).toBeNull();
  });

  it.each([
    ["no data array", { next_cursor: null }],
    ["a numeric cursor", { data: [], next_cursor: 5 }],
    ["a row without an actor", page([{ ...auditRow(), actor: undefined }])],
    ["a row whose metadata is an array", page([auditRow({ metadata: [] })])],
    ["a row with a numeric resource ID", page([auditRow({ resource_id: 7 })])],
  ])("rejects %s", (_name, body) => {
    expect(parseAuditEventPage(body)).toBeNull();
  });
});

describe("listAuditEvents", () => {
  it("sends only the filters that are set, under the §19.2 names", async () => {
    const { api, requests } = clientAnswering(
      () =>
        new Response(JSON.stringify(page([])), { headers: { "Content-Type": "application/json" } }),
    );
    await listAuditEvents(api, {
      resource_type: "purchase_request",
      resource_id: "",
      action: "approval.approved",
      occurred_from: "2026-12-18T00:00:00Z",
      cursor: "abc",
    });
    const url = requests[0];
    expect(url?.pathname).toBe("/v1/audit-events");
    expect(Object.fromEntries(url?.searchParams ?? [])).toEqual({
      resource_type: "purchase_request",
      action: "approval.approved",
      occurred_from: "2026-12-18T00:00:00Z",
      cursor: "abc",
    });
  });

  it("rejects a malformed body", async () => {
    const { api } = clientAnswering(
      () =>
        new Response(JSON.stringify({ data: "x" }), {
          headers: { "Content-Type": "application/json" },
        }),
    );
    await expect(listAuditEvents(api, {})).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it("rejects an API refusal with ApiError carrying the code", async () => {
    const { api } = clientAnswering(
      () =>
        new Response(
          JSON.stringify({
            type: "t",
            title: "t",
            status: 403,
            detail: "d",
            code: "insufficient_role",
            required_role: "tenant_admin",
          }),
          { status: 403, headers: { "Content-Type": "application/problem+json" } },
        ),
    );
    const error: unknown = await listAuditEvents(api, { resource_type: "agent" }).catch(
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe("insufficient_role");
  });
});

describe("auditResourceTypesFor", () => {
  it("offers every type to a tenant admin", () => {
    expect(auditResourceTypesFor(["tenant_admin"])).toEqual(AUDIT_RESOURCE_TYPES);
    expect(auditResourceTypesFor(["tenant_admin", "approver"])).toEqual(AUDIT_RESOURCE_TYPES);
  });

  it("offers only purchase and hold types to an approver-only person (§19.1a)", () => {
    expect(auditResourceTypesFor(["approver"])).toEqual([
      "purchase_request",
      "spending_reservation",
    ]);
    expect(APPROVER_AUDIT_RESOURCE_TYPES).toEqual(["purchase_request", "spending_reservation"]);
  });
});

describe("isAuditResourceType", () => {
  it("accepts exactly the §19.2 values", () => {
    expect(AUDIT_RESOURCE_TYPES.every(isAuditResourceType)).toBe(true);
    expect(isAuditResourceType("purchase")).toBe(false);
    expect(isAuditResourceType("")).toBe(false);
  });
});
