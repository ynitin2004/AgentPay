import { describe, expect, it, vi } from "vitest";

import { createApiClient } from "@/lib/api/client";
import { ApiError } from "@/lib/api/problem";

const BASE = "http://console.test";
const TOKEN = "header.payload.signature";

function jsonResponse(body: unknown, status = 200, contentType = "application/json"): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": contentType } });
}

describe("createApiClient", () => {
  it("sends the bearer token to the same-origin /v1 path", async () => {
    const send = vi.fn<(request: Request) => Promise<Response>>(async () =>
      jsonResponse({ data: [], next_cursor: null }),
    );
    const client = createApiClient({ baseUrl: BASE, getToken: () => TOKEN, fetch: send });

    const { data } = await client.GET("/v1/approvals");

    expect(data).toEqual({ data: [], next_cursor: null });
    const request = send.mock.calls[0]?.[0];
    expect(request?.url).toBe(`${BASE}/v1/approvals`);
    expect(request?.headers.get("Authorization")).toBe(`Bearer ${TOKEN}`);
  });

  it("sends no Authorization header when signed out", async () => {
    const send = vi.fn<(request: Request) => Promise<Response>>(async () =>
      jsonResponse({ data: [], next_cursor: null }),
    );
    const client = createApiClient({ baseUrl: BASE, getToken: () => null, fetch: send });

    await client.GET("/v1/approvals");

    expect(send.mock.calls[0]?.[0].headers.has("Authorization")).toBe(false);
  });

  it("reads the token on every call", async () => {
    let token: string | null = "first";
    const send = vi.fn<(request: Request) => Promise<Response>>(async () =>
      jsonResponse({ data: [], next_cursor: null }),
    );
    const client = createApiClient({ baseUrl: BASE, getToken: () => token, fetch: send });

    await client.GET("/v1/approvals");
    token = "second";
    await client.GET("/v1/approvals");

    expect(send.mock.calls[1]?.[0].headers.get("Authorization")).toBe("Bearer second");
  });

  it("rejects a problem+json answer with a typed ApiError that carries no token", async () => {
    const problem = {
      type: "urn:agentpay:problem:credential-expired",
      title: "Credential expired",
      status: 401,
      detail: "The credential has expired.",
      code: "credential_expired",
      correlation_id: "6f1d8c3a-2b0e-4f7a-9c1d-5e8b7a2f4c10",
    };
    const send = vi.fn(async () => jsonResponse(problem, 401, "application/problem+json"));
    const client = createApiClient({ baseUrl: BASE, getToken: () => TOKEN, fetch: send });

    const failure = await client.GET("/v1/approvals").catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(ApiError);
    const apiError = failure as ApiError;
    expect(apiError.status).toBe(401);
    expect(apiError.code).toBe("credential_expired");
    expect(apiError.problem?.correlationId).toBe(problem.correlation_id);
    expect(JSON.stringify({ ...apiError, message: apiError.message })).not.toContain(TOKEN);
  });

  it("rejects a non-problem error answer with a null problem", async () => {
    const send = vi.fn(async () => new Response("bad gateway", { status: 502 }));
    const client = createApiClient({ baseUrl: BASE, getToken: () => TOKEN, fetch: send });

    const failure = await client.GET("/v1/approvals").catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).status).toBe(502);
    expect((failure as ApiError).problem).toBeNull();
  });
});
