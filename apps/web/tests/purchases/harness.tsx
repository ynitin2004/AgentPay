import { vi } from "vitest";

import { createApiClient, type ApiClient } from "@/lib/api/client";
import type { ApiError } from "@/lib/api/problem";
import type { PurchaseRequest } from "@/lib/api/purchases";
import type { Session } from "@/lib/auth/session";

/**
 * Test harness for the purchase screens: the App Router hooks, and `useSession` replaced by a
 * controlled value whose `api` is the real typed client over a routed fake `fetch`. The shell's
 * own reactions to 401 and 403 are tested in tests/shell; here `onError` is recorded.
 */

export const router = { push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() };
export const navigation = { searchParams: new URLSearchParams() };

vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/",
  useSearchParams: () => navigation.searchParams,
}));

export const BASE = "http://console.test";
export const REQUEST_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";
export const AGENT_ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";
export const APPROVER_ID = "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48";
export const CORRELATION_ID = "b2f0c1d4-7e3a-4c95-8a61-0d9e2f4b7c38";

type Handler = (request: Request) => Response | Promise<Response>;

interface Harness {
  session: Session | null;
  roles: string[];
  routes: Map<string, Handler[]>;
  calls: Request[];
  errors: ApiError[];
  /** The shell's two-minute expiry warning is showing. */
  expiringSoon: boolean;
  api: ApiClient;
}

function makeApi(state: Omit<Harness, "api">): ApiClient {
  return createApiClient({
    baseUrl: BASE,
    getToken: () => (state.session === null ? null : state.session.token),
    onError: (error) => state.errors.push(error),
    fetch: async (request) => {
      state.calls.push(request.clone());
      const url = new URL(request.url);
      const key = `${request.method} ${url.pathname}`;
      const queue = state.routes.get(key);
      const handler = queue !== undefined && queue.length > 1 ? queue.shift() : queue?.[0];
      if (handler === undefined) {
        throw new TypeError(`no route for ${key}`);
      }
      return handler(request);
    },
  });
}

const initial: Omit<Harness, "api"> = {
  session: null,
  roles: [],
  routes: new Map(),
  calls: [],
  errors: [],
  expiringSoon: false,
};
export const harness: Harness = { ...initial, api: makeApi(initial) };

/** Resets the harness: signed in with `roles`, no routes, no calls. */
export function resetHarness(roles: string[] = ["approver"], signedIn = true): void {
  harness.session = signedIn
    ? {
        token: "header.payload.signature",
        expiresAt: new Date(Date.now() + 15 * 60 * 1000),
        subject: "approver-a",
      }
    : null;
  harness.roles = roles;
  harness.routes = new Map();
  harness.calls = [];
  harness.errors = [];
  harness.expiringSoon = false;
  harness.api = makeApi(harness);
  navigation.searchParams = new URLSearchParams();
  router.push.mockClear();
  router.replace.mockClear();
}

/**
 * Answers `METHOD /path` with each handler once, in order; the last one keeps answering.
 */
export function route(key: string, ...handlers: Handler[]): void {
  harness.routes.set(key, handlers);
}

vi.mock("@/components/shell/SessionProvider", () => ({
  useSession: () => ({
    session: harness.session,
    me:
      harness.session === null
        ? { status: "signed_out" }
        : {
            status: "ready",
            me: {
              humanPrincipalId: APPROVER_ID,
              subject: "approver-a",
              tenantId: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
              roles: harness.roles,
              platformAdmin: false,
            },
          },
    expiringSoon: harness.expiringSoon,
    api: harness.api,
    signIn: vi.fn(),
    signOut: vi.fn(),
    refreshMe: vi.fn(),
  }),
}));

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

export function problem(
  status: number,
  code: string,
  extensions: Record<string, unknown> = {},
  headers: Record<string, string> = {},
): Response {
  return new Response(
    JSON.stringify({
      type: `urn:agentpay:problem:${code}`,
      title: code,
      status,
      detail: "detail text the console never shows",
      code,
      correlation_id: CORRELATION_ID,
      ...extensions,
    }),
    { status, headers: { "Content-Type": "application/problem+json", ...headers } },
  );
}

export function purchase(overrides: Partial<PurchaseRequest> = {}): PurchaseRequest {
  return {
    request_id: REQUEST_ID,
    tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
    agent_id: AGENT_ID,
    merchant_id: "merchant-flipkart-demo",
    amount_minor: 6499900,
    currency: "INR",
    purpose: "Replacement laptop for the design team",
    description: null,
    status: "PENDING_APPROVAL",
    decision: "REQUIRE_HUMAN_APPROVAL",
    reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    policy_version_id: "5e2b9d14-0c7a-4f38-b6e1-9a3d2c4f8e05",
    policy_version: 3,
    reservation: {
      status: "HELD",
      budget_period: "2026-12-18",
      expires_at: "2099-12-18T11:05:00.000000Z",
    },
    created_at: "2026-12-18T10:05:00.000000Z",
    updated_at: "2026-12-18T10:05:00.000000Z",
    expires_at: "2099-12-18T11:05:00.000000Z",
    approval: null,
    grant: null,
    execution: null,
    ...overrides,
  };
}

export function page<T>(data: T[], nextCursor: string | null = null) {
  return { data, next_cursor: nextCursor };
}

export function callsTo(key: string): Request[] {
  return harness.calls.filter(
    (request) => `${request.method} ${new URL(request.url).pathname}` === key,
  );
}
