import { render } from "@testing-library/react";
import { useLayoutEffect } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { router } from "./navigation-mock";

import { HomeLanding } from "@/components/shell/HomeLanding";
import type { MeState, SessionContextValue } from "@/components/shell/SessionProvider";

const session = { token: "t", expiresAt: new Date("2026-12-28T12:00:00Z"), subject: "person-a" };
let current: Pick<SessionContextValue, "session" | "me" | "signOut" | "refreshMe">;

vi.mock("@/components/shell/SessionProvider", () => ({ useSession: () => current }));

function meWith(roles: string[]): MeState {
  return {
    status: "ready",
    me: {
      humanPrincipalId: "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48",
      subject: "person-a",
      tenantId: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
      roles,
      platformAdmin: false,
    },
  };
}

function signedIn(me: MeState) {
  current = { session, me, signOut: vi.fn(), refreshMe: vi.fn() };
}

/** Every navigation the page asked for, in order. */
let navigations: string[];

/**
 * Stands in for a person's click on a nav link that lands in the same browser task as the commit
 * that first shows the navigation. Layout effects run inside that commit, so this one runs after
 * HomeLanding's layout effect and before any passive effect.
 */
function ClickInSameTask({ href }: { readonly href: string }) {
  useLayoutEffect(() => {
    router.push(href);
  }, [href]);
  return null;
}

beforeEach(() => {
  navigations = [];
  router.push.mockReset();
  router.replace.mockReset();
  router.push.mockImplementation((href: string) => navigations.push(`push ${href}`));
  router.replace.mockImplementation((href: string) => navigations.push(`replace ${href}`));
});

describe("HomeLanding redirect (CONSOLE §4.6)", () => {
  it("sends a signed-in person to the first screen their roles allow", () => {
    signedIn(meWith(["tenant_admin"]));
    render(<HomeLanding signInAvailable />);
    expect(navigations).toEqual(["replace /purchases"]);
  });

  it("does not override a navigation made right after the roles become known", () => {
    signedIn({ status: "loading" });
    const { rerender } = render(<HomeLanding signInAvailable />);
    expect(navigations).toEqual([]);

    signedIn(meWith(["tenant_admin"]));
    rerender(
      <>
        <HomeLanding signInAvailable />
        <ClickInSameTask href="/audit" />
      </>,
    );
    // The router keeps the last navigation, so the person's must come after the redirect.
    expect(navigations).toEqual(["replace /purchases", "push /audit"]);
  });

  it("redirects at most once while the home page is still showing", () => {
    signedIn(meWith(["approver"]));
    const { rerender } = render(<HomeLanding signInAvailable />);
    router.push("/audit");

    // humans/me re-read with other roles while the person's navigation is still in flight.
    signedIn(meWith(["tenant_admin"]));
    rerender(<HomeLanding signInAvailable />);
    expect(navigations).toEqual(["replace /queue", "push /audit"]);
  });

  it("stays on home when the roles allow no screen", () => {
    signedIn(meWith([]));
    render(<HomeLanding signInAvailable />);
    expect(navigations).toEqual([]);
  });
});
