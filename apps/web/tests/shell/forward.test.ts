// @vitest-environment node
import { describe, expect, it, vi } from "vitest";

import { apiTarget, forward, type Fetch, type ForwardLog } from "@/lib/server/forward";

const TOKEN = "header.payload.signature";
const quiet: ForwardLog = () => undefined;

function upstreamReturning(response: Response) {
  return vi.fn<Fetch>(async () => response);
}

describe("apiTarget", () => {
  it("keeps the path and query and takes the API origin", () => {
    const request = new Request("http://127.0.0.1:3000/v1/approvals?limit=10&cursor=abc");
    expect(apiTarget(request, "http://api.internal:8080").toString()).toBe(
      "http://api.internal:8080/v1/approvals?limit=10&cursor=abc",
    );
  });
});

describe("forward", () => {
  it("passes method, body and the allow-listed request headers only; drops cookies", async () => {
    const upstream = upstreamReturning(new Response("{}", { status: 200 }));
    const request = new Request("http://127.0.0.1:3000/v1/purchase-requests/x/approve", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Idempotency-Key": "k-1",
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Correlation-ID": "c-1",
        Cookie: "session=abc",
        "X-Forwarded-For": "203.0.113.9",
        "X-Agentpay-Role": "tenant_admin",
        Origin: "http://127.0.0.1:3000",
      },
      body: '{"note":"ok"}',
    });
    const target = new URL("http://api.internal:8080/v1/purchase-requests/x/approve");

    await forward(request, target, { fetchImpl: upstream, log: quiet });

    const [calledTarget, init] = upstream.mock.calls[0] ?? [];
    expect(calledTarget).toBe(target);
    expect(init?.method).toBe("POST");
    const sent = new Headers(init?.headers);
    expect([...sent.keys()].sort()).toEqual([
      "accept",
      "authorization",
      "content-type",
      "idempotency-key",
      "x-correlation-id",
    ]);
    expect(sent.get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(new TextDecoder().decode(init?.body as ArrayBuffer)).toBe('{"note":"ok"}');
  });

  it("returns status and body unchanged with only the allow-listed response headers", async () => {
    const problem = { code: "insufficient_role", status: 403 };
    const upstream = upstreamReturning(
      new Response(JSON.stringify(problem), {
        status: 403,
        headers: {
          "Content-Type": "application/problem+json",
          "Cache-Control": "no-store",
          "X-Correlation-ID": "c-2",
          "Retry-After": "3",
          "Set-Cookie": "tracking=1",
          "WWW-Authenticate": 'Bearer realm="agentpay"',
          Server: "uvicorn",
        },
      }),
    );
    const response = await forward(
      new Request("http://c/v1/agents"),
      new URL("http://a/v1/agents"),
      { fetchImpl: upstream, log: quiet },
    );
    expect(response.status).toBe(403);
    expect([...response.headers.keys()].sort()).toEqual([
      "cache-control",
      "content-type",
      "retry-after",
      "x-correlation-id",
    ]);
    expect(await response.json()).toEqual(problem);
  });

  it("sends no body for GET", async () => {
    const upstream = upstreamReturning(new Response("{}", { status: 200 }));
    await forward(new Request("http://c/v1/agents"), new URL("http://a/v1/agents"), {
      fetchImpl: upstream,
      log: quiet,
    });
    expect(upstream.mock.calls[0]?.[1]?.body).toBeNull();
  });

  it("answers 502 upstream_unavailable when the API is unreachable", async () => {
    const upstream = vi.fn<Fetch>(async () => {
      throw new TypeError("fetch failed");
    });
    const response = await forward(
      new Request("http://c/v1/agents"),
      new URL("http://a/v1/agents"),
      { fetchImpl: upstream, log: quiet },
    );
    expect(response.status).toBe(502);
    expect(response.headers.get("content-type")).toBe("application/problem+json");
    expect(await response.json()).toMatchObject({ status: 502, code: "upstream_unavailable" });
  });

  it("answers 502 upstream_unavailable when the API does not answer in time", async () => {
    const upstream = vi.fn<Fetch>(
      (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
        }),
    );
    const response = await forward(
      new Request("http://c/v1/agents"),
      new URL("http://a/v1/agents"),
      { fetchImpl: upstream, log: quiet, timeoutMs: 20 },
    );
    expect(response.status).toBe(502);
    expect(await response.json()).toMatchObject({ code: "upstream_unavailable" });
  });

  it("logs method, path and status only: no token, query or body", async () => {
    const log = vi.fn<ForwardLog>();
    const upstream = upstreamReturning(new Response("{}", { status: 200 }));
    await forward(
      new Request("http://c/v1/approvals?cursor=secretish", {
        method: "POST",
        headers: { Authorization: `Bearer ${TOKEN}` },
        body: '{"note":"private"}',
      }),
      new URL("http://a/v1/approvals"),
      { fetchImpl: upstream, log },
    );
    expect(log.mock.calls).toEqual([[{ method: "POST", path: "/v1/approvals", status: 200 }]]);
  });
});
