import { describe, expect, it, vi } from "vitest";

import { createAuthorisedFetch } from "@/lib/api/client";
import { MalformedResponseError, fetchHumansMe, parseHumanMe } from "@/lib/api/humans-me";
import { ApiError } from "@/lib/api/problem";

const body = {
  human_principal_id: "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48",
  subject: "approver-a",
  tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
  roles: ["approver"],
  platform_admin: false,
};

describe("parseHumanMe (API_SPEC §19.10)", () => {
  it("parses the documented body", () => {
    expect(parseHumanMe(body)).toEqual({
      humanPrincipalId: body.human_principal_id,
      subject: "approver-a",
      tenantId: body.tenant_id,
      roles: ["approver"],
      platformAdmin: false,
    });
  });

  it("accepts no membership and unknown roles", () => {
    expect(parseHumanMe({ ...body, tenant_id: null, roles: [] })?.tenantId).toBeNull();
    expect(parseHumanMe({ ...body, roles: ["auditor"] })?.roles).toEqual(["auditor"]);
  });

  it("refuses a malformed body", () => {
    expect(parseHumanMe({ ...body, roles: "approver" })).toBeNull();
    expect(parseHumanMe({ ...body, roles: [1] })).toBeNull();
    expect(parseHumanMe({ ...body, platform_admin: "false" })).toBeNull();
    expect(parseHumanMe({ ...body, tenant_id: undefined })).toBeNull();
    expect(parseHumanMe(null)).toBeNull();
  });
});

describe("fetchHumansMe", () => {
  it("calls /v1/humans/me on the console origin with the token", async () => {
    const send = vi.fn<(request: Request) => Promise<Response>>(async () => Response.json(body));
    const me = await fetchHumansMe(createAuthorisedFetch({ getToken: () => "t", fetch: send }));
    const request = send.mock.calls[0]?.[0];
    expect(request?.url).toBe(`${window.location.origin}/v1/humans/me`);
    expect(request?.headers.get("Authorization")).toBe("Bearer t");
    expect(me.subject).toBe("approver-a");
  });

  it("rejects with ApiError on 403 and MalformedResponseError on a bad body", async () => {
    const forbidden = createAuthorisedFetch({
      getToken: () => "t",
      fetch: async () =>
        new Response(
          JSON.stringify({
            type: "x",
            title: "x",
            status: 403,
            detail: "x",
            code: "insufficient_role",
          }),
          { status: 403, headers: { "Content-Type": "application/problem+json" } },
        ),
    });
    await expect(fetchHumansMe(forbidden)).rejects.toBeInstanceOf(ApiError);
    const malformed = createAuthorisedFetch({
      getToken: () => "t",
      fetch: async () => Response.json({ subject: 1 }),
    });
    await expect(fetchHumansMe(malformed)).rejects.toBeInstanceOf(MalformedResponseError);
  });
});
