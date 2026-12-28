import { vi } from "vitest";

import type { SessionContextValue } from "@/components/shell/SessionProvider";
import { createApiClient } from "@/lib/api/client";
import type { HumanMe } from "@/lib/api/humans-me";

/**
 * Test doubles for the agent, policy and audit screens: the App Router hooks, and the session
 * context with a typed client whose `fetch` is a handler the test controls. Import this module
 * before the component under test so the mocks are in place.
 */
export const router = { push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() };

vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/",
}));

export const sessionRef: { current: SessionContextValue | null } = { current: null };

vi.mock("@/components/shell/SessionProvider", () => ({
  useSession: () => {
    if (sessionRef.current === null) {
      throw new Error("sessionRef.current is not set");
    }
    return sessionRef.current;
  },
}));

export const ORIGIN = "http://console.test";

export type Handler = (url: URL, request: Request) => Response | Promise<Response>;

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export function problem(
  status: number,
  code: string,
  extensions: Record<string, unknown> = {},
): Response {
  return new Response(
    JSON.stringify({
      type: `https://agentpay.example/problems/${code}`,
      title: code,
      status,
      detail: code,
      code,
      correlation_id: "corr-0001",
      ...extensions,
    }),
    { status, headers: { "Content-Type": "application/problem+json" } },
  );
}

export interface FakeApi {
  readonly requests: URL[];
  setHandler(handler: Handler): void;
}

export function signIn(
  roles: readonly string[],
  handler: Handler,
  options: { readonly signedOut?: boolean } = {},
): FakeApi {
  let current = handler;
  const requests: URL[] = [];
  const api = createApiClient({
    getToken: () => "test-token",
    baseUrl: ORIGIN,
    fetch: async (request) => {
      const url = new URL(request.url);
      requests.push(url);
      return current(url, request);
    },
  });
  const me: HumanMe = {
    humanPrincipalId: "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48",
    subject: "person-a",
    tenantId: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
    roles,
    platformAdmin: false,
  };
  sessionRef.current = {
    session: options.signedOut
      ? null
      : { token: "test-token", expiresAt: new Date(Date.now() + 600_000), subject: "person-a" },
    me: options.signedOut ? { status: "signed_out" } : { status: "ready", me },
    expiringSoon: false,
    api,
    signIn: vi.fn(),
    signOut: vi.fn(),
    refreshMe: vi.fn(),
  };
  return {
    requests,
    setHandler(next: Handler) {
      current = next;
    },
  };
}

/** A handler that never answers, for the loading state. */
export const pending: Handler = () => new Promise<Response>(() => undefined);
