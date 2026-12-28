import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { router } from "./navigation-mock";

import { SignInForm } from "@/app/sign-in/SignInForm";
import { AppShell } from "@/components/shell/AppShell";
import { SessionProvider } from "@/components/shell/SessionProvider";
import { clearSession, getSession, setSession } from "@/lib/auth/session";

const TOKEN = "header.payload.signature";
const people = [
  { subject: "approver-a", tenant_name: "Acme", roles: ["approver"] },
  { subject: "nobody", tenant_name: null, roles: [] },
];
const me = {
  human_principal_id: "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48",
  subject: "approver-a",
  tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
  roles: ["approver"],
  platform_admin: false,
};

type Route = (request: Request) => Response | Promise<Response>;

function stubFetch(routes: Record<string, Route>) {
  const calls: Request[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(
        new URL(String(input instanceof Request ? input.url : input), window.location.origin),
        init,
      );
      calls.push(input instanceof Request ? input : request);
      const key = `${request.method} ${new URL(request.url).pathname}`;
      const route = routes[key];
      if (route === undefined) {
        throw new TypeError(`no route for ${key}`);
      }
      return route(request);
    }),
  );
  return calls;
}

function renderSignIn() {
  return render(
    <SessionProvider>
      <AppShell>
        <SignInForm />
      </AppShell>
    </SessionProvider>,
  );
}

beforeEach(() => {
  router.push.mockClear();
});

afterEach(() => {
  act(() => clearSession("signed_out"));
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("SignInForm (CONSOLE §6.1)", () => {
  it("lists people with roles as text and signs in with the token kept in memory", async () => {
    const calls = stubFetch({
      "GET /dev-auth/people": () => Response.json({ data: people }),
      "POST /dev-auth/tokens": () =>
        Response.json({
          access_token: TOKEN,
          token_type: "Bearer",
          expires_at: new Date(Date.now() + 900_000).toISOString(),
        }),
      "GET /v1/humans/me": () => Response.json(me),
    });
    const user = userEvent.setup();
    renderSignIn();

    const group = await screen.findByRole("group", { name: "Sign in as" });
    expect(group).toHaveTextContent("approver-a: Acme, approver");
    expect(group).toHaveTextContent("nobody: no tenant, no role");

    await user.click(screen.getByRole("radio", { name: /approver-a/ }));
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/"));
    expect(getSession()?.token).toBe(TOKEN);
    expect(await screen.findByText(/Signed in as/)).toHaveTextContent(
      "Signed in as approver-a (approver) in tenant 2b0c6f3e",
    );
    expect(screen.getByRole("navigation", { name: "Main" })).toHaveTextContent("Queue");

    const tokenRequest = calls.find((request) => request.url.endsWith("/dev-auth/tokens"));
    expect(tokenRequest?.headers.get("content-type")).toBe("application/json");
    const meRequest = calls.find((request) => request.url.endsWith("/v1/humans/me"));
    expect(meRequest?.headers.get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(document.body.textContent).not.toContain(TOKEN);
    expect(window.location.href).not.toContain(TOKEN);
  });

  it("shows the empty state when nobody is seeded", async () => {
    stubFetch({ "GET /dev-auth/people": () => Response.json({ data: [] }) });
    renderSignIn();
    expect(await screen.findByText(/No people are seeded yet/)).toBeInTheDocument();
  });

  it("shows the unreachable state with a retry when the service is down", async () => {
    stubFetch({ "GET /dev-auth/people": () => new Response(null, { status: 502 }) });
    renderSignIn();
    expect(await screen.findByText(/The local sign-in service is not running/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });

  it("reloads the list and says so when the subject is no longer seeded", async () => {
    stubFetch({
      "GET /dev-auth/people": () => Response.json({ data: people }),
      "POST /dev-auth/tokens": () => new Response(null, { status: 404 }),
    });
    const user = userEvent.setup();
    renderSignIn();
    await user.click(await screen.findByRole("radio", { name: /nobody/ }));
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    const alert = await screen.findByRole("alert");
    await waitFor(() => expect(alert).toHaveTextContent("That person is no longer seeded."));
    await waitFor(() => expect(alert).toHaveFocus());
    expect(getSession()).toBeNull();
  });
});

describe("session expiry (CONSOLE §4.4)", () => {
  it("warns two minutes before expiry, then drops the token and goes to sign-in", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false, toFake: ["setTimeout", "clearTimeout", "Date"] });
    stubFetch({ "GET /v1/humans/me": () => Response.json(me) });
    renderSignIn();
    act(() =>
      setSession({
        token: TOKEN,
        expiresAt: new Date(Date.now() + 150_000),
        subject: "approver-a",
      }),
    );
    expect(screen.queryByText(/Your session ends in 2 minutes/)).not.toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(31_000);
    });
    expect(screen.getByText(/Your session ends in 2 minutes/)).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(120_000);
    });
    expect(getSession()).toBeNull();
    expect(router.push).toHaveBeenCalledWith("/sign-in");
  });
});
