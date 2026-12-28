import { describe, expect, it } from "vitest";

import { apiErrorFromResponse, parseProblem } from "@/lib/api/problem";

const envelope = {
  type: "urn:agentpay:problem:insufficient-role",
  title: "Insufficient role",
  status: 403,
  detail: "The principal lacks the required role.",
  code: "insufficient_role",
  correlation_id: "6f1d8c3a-2b0e-4f7a-9c1d-5e8b7a2f4c10",
  required_role: "approver",
};

describe("parseProblem", () => {
  it("parses the standard members and keeps extensions apart", () => {
    const problem = parseProblem(envelope);
    expect(problem).toEqual({
      type: envelope.type,
      title: envelope.title,
      status: 403,
      detail: envelope.detail,
      code: "insufficient_role",
      correlationId: envelope.correlation_id,
      extensions: { required_role: "approver" },
    });
  });

  it("accepts a problem without a correlation ID", () => {
    const body: Record<string, unknown> = { ...envelope };
    delete body["correlation_id"];
    expect(parseProblem(body)?.correlationId).toBeNull();
  });

  it.each(["type", "title", "status", "detail", "code"])("refuses a body without %s", (member) => {
    const body: Record<string, unknown> = { ...envelope };
    delete body[member];
    expect(parseProblem(body)).toBeNull();
  });

  it("refuses wrongly typed members and non-objects", () => {
    expect(parseProblem({ ...envelope, status: "403" })).toBeNull();
    expect(parseProblem({ ...envelope, status: 403.5 })).toBeNull();
    expect(parseProblem({ ...envelope, code: 7 })).toBeNull();
    expect(parseProblem({ ...envelope, correlation_id: 1 })).toBeNull();
    expect(parseProblem([envelope])).toBeNull();
    expect(parseProblem(null)).toBeNull();
    expect(parseProblem("insufficient_role")).toBeNull();
  });
});

describe("apiErrorFromResponse", () => {
  it("attaches the problem and Retry-After from a problem+json answer", async () => {
    const response = new Response(
      JSON.stringify({ ...envelope, status: 429, code: "rate_limited" }),
      {
        status: 429,
        headers: { "Content-Type": "application/problem+json", "Retry-After": "7" },
      },
    );
    const error = await apiErrorFromResponse(response);
    expect(error.status).toBe(429);
    expect(error.code).toBe("rate_limited");
    expect(error.retryAfterSeconds).toBe(7);
  });

  it("leaves the problem null for a body of another content type", async () => {
    const response = new Response(JSON.stringify(envelope), {
      status: 403,
      headers: { "Content-Type": "application/json" },
    });
    const error = await apiErrorFromResponse(response);
    expect(error.problem).toBeNull();
    expect(error.code).toBeNull();
  });

  it("leaves the problem null for malformed JSON and ignores a date Retry-After", async () => {
    const response = new Response("{not json", {
      status: 500,
      headers: {
        "Content-Type": "application/problem+json",
        "Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT",
      },
    });
    const error = await apiErrorFromResponse(response);
    expect(error.problem).toBeNull();
    expect(error.retryAfterSeconds).toBeNull();
    expect(error.message).toBe("API error 500");
  });
});
