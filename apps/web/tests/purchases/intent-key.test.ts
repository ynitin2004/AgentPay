import { describe, expect, it } from "vitest";

import { createIntentKeyStore, keepsKeyAfter } from "@/components/decision/intent-key";
import { ApiError, type ApiProblem } from "@/lib/api/problem";

const REQUEST = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";
const OTHER_REQUEST = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b14";

function counter() {
  let n = 0;
  return () => `key-${++n}`;
}

function apiError(status: number, code: string | null): ApiError {
  const problem: ApiProblem | null =
    code === null
      ? null
      : { type: "t", title: "t", status, detail: "d", code, correlationId: null, extensions: {} };
  return new ApiError(status, problem, null);
}

describe("idempotency key per intent (CONSOLE §6.5)", () => {
  it("makes a UUID key by default", () => {
    const store = createIntentKeyStore();
    const key = store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "" });
    expect(key).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("reuses the key for a retry of the same request, action and note", () => {
    const store = createIntentKeyStore(counter());
    const intent = { requestId: REQUEST, action: "approve", note: "ok" } as const;
    expect(store.keyFor("approver-a", intent)).toBe("key-1");
    expect(store.keyFor("approver-a", { ...intent })).toBe("key-1");
  });

  it("makes a new key when the note changes", () => {
    const store = createIntentKeyStore(counter());
    store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "ok" });
    expect(store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "ok!" })).toBe(
      "key-2",
    );
  });

  it("makes a new key when the action switches from approve to deny", () => {
    const store = createIntentKeyStore(counter());
    store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "" });
    expect(store.keyFor("approver-a", { requestId: REQUEST, action: "deny", note: "" })).toBe(
      "key-2",
    );
  });

  it("does not bring back an old key after the intent changed and changed back", () => {
    const store = createIntentKeyStore(counter());
    store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "a" });
    store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "b" });
    expect(store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "a" })).toBe(
      "key-3",
    );
  });

  it("keeps separate keys for separate requests", () => {
    const store = createIntentKeyStore(counter());
    store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "" });
    expect(
      store.keyFor("approver-a", { requestId: OTHER_REQUEST, action: "approve", note: "" }),
    ).toBe("key-2");
    expect(store.keyFor("approver-a", { requestId: REQUEST, action: "approve", note: "" })).toBe(
      "key-1",
    );
  });

  it("discards the key after a definitive answer", () => {
    const store = createIntentKeyStore(counter());
    const intent = { requestId: REQUEST, action: "deny", note: "" } as const;
    store.keyFor("approver-a", intent);
    store.discard(REQUEST);
    expect(store.keyFor("approver-a", intent)).toBe("key-2");
  });

  it("keeps the key across a re-sign-in as the same person, not as another", () => {
    const store = createIntentKeyStore(counter());
    const intent = { requestId: REQUEST, action: "approve", note: "" } as const;
    store.keyFor("approver-a", intent);
    expect(store.keyFor("approver-a", intent)).toBe("key-1");
    expect(store.keyFor("approver-b", intent)).toBe("key-2");
    expect(store.keyFor("approver-a", intent)).toBe("key-3");
  });

  it("forgets every key on clear (deliberate sign-out)", () => {
    const store = createIntentKeyStore(counter());
    const intent = { requestId: REQUEST, action: "approve", note: "" } as const;
    store.keyFor("approver-a", intent);
    store.clear();
    expect(store.keyFor("approver-a", intent)).toBe("key-2");
  });
});

describe("which answers keep the key for a retry", () => {
  it.each([
    [apiError(500, "internal_error")],
    [apiError(503, "purchase_request_busy")],
    [apiError(503, "rate_limit_unavailable")],
    [apiError(503, "authentication_unavailable")],
    [apiError(409, "idempotency_in_progress")],
    [apiError(429, "rate_limited")],
    [apiError(401, "credential_expired")],
    [apiError(502, null)],
    [new TypeError("network failure")],
  ])("keeps it after %s", (error) => {
    expect(keepsKeyAfter(error)).toBe(true);
  });

  it.each([
    [apiError(403, "insufficient_role")],
    [apiError(404, "not_found")],
    [apiError(409, "purchase_request_not_pending")],
    [apiError(409, "idempotency_key_conflict")],
    [apiError(422, "validation_error")],
    [apiError(400, "invalid_idempotency_key")],
  ])("discards it after %s", (error) => {
    expect(keepsKeyAfter(error)).toBe(false);
  });
});
