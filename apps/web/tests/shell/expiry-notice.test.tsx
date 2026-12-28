import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { router } from "./navigation-mock";

import { AppShell } from "@/components/shell/AppShell";
import { ExpiryNotice } from "@/components/shell/ExpiryNotice";
import { useModalPresence } from "@/components/shell/modal-presence";
import { SessionProvider } from "@/components/shell/SessionProvider";
import {
  clearSession,
  getSession,
  lastSignedInSubject,
  lastSignOutReason,
  rememberDraft,
  setSession,
  takeDraft,
  takeReturnTo,
} from "@/lib/auth/session";

const me = {
  human_principal_id: "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48",
  subject: "approver-a",
  tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
  roles: ["approver"],
  platform_admin: false,
};

beforeEach(() => {
  router.push.mockClear();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Response.json(me)),
  );
});

afterEach(() => {
  act(() => clearSession("signed_out"));
  window.history.replaceState(null, "", "/");
  vi.unstubAllGlobals();
});

function startSession(expiresInMs: number) {
  act(() =>
    setSession({
      token: "header.payload.signature",
      expiresAt: new Date(Date.now() + expiresInMs),
      subject: "approver-a",
    }),
  );
}

describe("ExpiryNotice (CONSOLE §4.4, WCAG 2.2.1, 4.1.3)", () => {
  it("is an empty status region until the warning is due", () => {
    render(<ExpiryNotice active={false} />);
    const region = screen.getByRole("status");
    expect(region).toBeEmptyDOMElement();
    expect(screen.queryByRole("link", { name: "Sign in again" })).not.toBeInTheDocument();
  });

  it("re-signs in with one action that keeps the route and the unsent note", async () => {
    const user = userEvent.setup();
    startSession(100_000);
    window.history.replaceState(null, "", "/purchases/019412a7?tab=1");
    rememberDraft("decision-note:019412a7", "Typed once only");
    render(<ExpiryNotice active />);
    expect(screen.getByRole("status")).toHaveTextContent("Your session ends in 2 minutes.");

    await user.click(screen.getByRole("link", { name: "Sign in again" }));

    expect(getSession()).toBeNull();
    expect(lastSignOutReason()).toBe("expired");
    expect(lastSignedInSubject()).toBe("approver-a");
    expect(router.push).toHaveBeenCalledWith("/sign-in");
    expect(takeReturnTo()).toBe("/purchases/019412a7?tab=1");
    expect(takeDraft("decision-note:019412a7")).toBe("Typed once only");
  });
});

function FakeModal() {
  useModalPresence();
  return <div role="dialog" aria-label="Fake" />;
}

function ShellWithModal() {
  const [open, setOpen] = useState(false);
  return (
    <SessionProvider>
      <AppShell>
        <button type="button" onClick={() => setOpen((value) => !value)}>
          Toggle modal
        </button>
        {open ? <FakeModal /> : null}
      </AppShell>
    </SessionProvider>
  );
}

describe("header expiry warning while a modal is open", () => {
  it("leaves the warning to the dialog while one is open, and shows it again after", async () => {
    const user = userEvent.setup();
    render(<ShellWithModal />);
    startSession(100_000);
    const text = /Your session ends in 2 minutes\./;
    expect(await screen.findByText(text)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Toggle modal" }));
    expect(screen.queryByText(text)).not.toBeInTheDocument();
    // The header's region stays rendered, empty, so the warning is announced when it returns.
    expect(screen.getByRole("banner").querySelector('[role="status"]')).toBeEmptyDOMElement();

    await user.click(screen.getByRole("button", { name: "Toggle modal" }));
    expect(screen.getByText(text)).toBeInTheDocument();
  });
});
