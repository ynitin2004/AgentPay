import { describe, expect, it } from "vitest";

import { ApiError, parseProblem } from "@/lib/api/problem";
import { describeError } from "@/lib/ui-state";

function apiError(
  status: number,
  code: string,
  extensions: Record<string, unknown> = {},
  retryAfter: number | null = null,
): ApiError {
  const problem = parseProblem({
    type: `urn:agentpay:problem:${code.replace(/_/g, "-")}`,
    title: "t",
    status,
    detail: "d",
    code,
    correlation_id: "corr-1",
    ...extensions,
  });
  return new ApiError(status, problem, retryAfter);
}

describe("describeError (CONSOLE §5)", () => {
  it.each([
    [401, "unauthenticated", "sign_in", "Your session is not valid. Sign in again."],
    [401, "invalid_credential", "sign_in", "Your session is not valid. Sign in again."],
    [401, "credential_expired", "sign_in", "Your session expired. Sign in again."],
    [
      403,
      "principal_type_not_allowed",
      "agent_principal",
      "This console is for people, not agents.",
    ],
    [
      404,
      "not_found",
      "not_found",
      "Not found. It does not exist, or it is not in your organisation.",
    ],
    [
      409,
      "idempotency_key_conflict",
      "conflict",
      "This action conflicts with an earlier attempt. Reload and try again.",
    ],
    [409, "idempotency_in_progress", "conflict", "Still processing your earlier attempt."],
    [
      409,
      "something_new",
      "conflict",
      "This action is no longer possible in the request's current state.",
    ],
    [400, "invalid_cursor", "invalid_cursor", "The list changed; showing the first page."],
    [422, "validation_error", "validation", "Something went wrong with this request."],
    [422, "forbidden_field", "validation", "Something went wrong with this request."],
    [
      503,
      "rate_limit_unavailable",
      "unavailable",
      "Approvals are briefly unavailable. Try again shortly. You can still deny.",
    ],
    [503, "purchase_request_busy", "unavailable", "The request is busy. Retrying …"],
    [
      503,
      "authentication_unavailable",
      "unavailable",
      "Sign-in cannot be checked right now. Try again shortly.",
    ],
    [500, "internal_error", "failure", "Something went wrong."],
    [418, "teapot", "failure", "Something went wrong."],
  ])("%d %s → %s", (status, code, kind, message) => {
    const state = describeError(apiError(status, code));
    expect(state.kind).toBe(kind);
    expect(state.message).toBe(message);
    expect(state.code).toBe(code);
    expect(state.correlationId).toBe("corr-1");
  });

  it("names the required role on 403 insufficient_role", () => {
    const state = describeError(apiError(403, "insufficient_role", { required_role: "approver" }));
    expect(state.kind).toBe("no_access");
    expect(state.requiredRole).toBe("approver");
    expect(state.message).toBe(
      "This page needs the approver role in your organisation. Roles are granted by an administrator.",
    );
  });

  it("names the current status on 409 purchase_request_not_pending", () => {
    const state = describeError(
      apiError(409, "purchase_request_not_pending", { request_status: "DENIED" }),
    );
    expect(state.requestStatus).toBe("DENIED");
    expect(state.message).toBe("This request is no longer pending. It is now DENIED.");
  });

  it("uses Retry-After on 429", () => {
    const state = describeError(apiError(429, "rate_limited", {}, 12));
    expect(state.kind).toBe("rate_limited");
    expect(state.retryAfterSeconds).toBe(12);
    expect(state.message).toBe("Too many requests. Try again in 12 seconds.");
  });

  it("treats a network error, a non-problem answer and upstream_unavailable as a failure", () => {
    expect(describeError(new TypeError("fetch failed")).kind).toBe("failure");
    expect(describeError(new ApiError(502, null, null)).kind).toBe("failure");
    const upstream = describeError(apiError(502, "upstream_unavailable"));
    expect(upstream.kind).toBe("failure");
    expect(upstream.message).toBe("Something went wrong.");
  });
});
