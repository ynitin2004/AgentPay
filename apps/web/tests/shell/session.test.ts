import { afterEach, describe, expect, it, vi } from "vitest";

import {
  clearSession,
  getSession,
  getToken,
  lastSignOutReason,
  lastSignedInSubject,
  rememberDraft,
  setSession,
  subscribe,
  takeDraft,
  takeReturnTo,
} from "@/lib/auth/session";

const session = {
  token: "header.payload.signature",
  expiresAt: new Date("2026-12-28T10:15:00Z"),
  subject: "approver-a",
};

afterEach(() => {
  clearSession("signed_out");
});

describe("session", () => {
  it("holds the token in memory until it expires", () => {
    setSession(session);
    expect(getToken(new Date("2026-12-28T10:14:59Z"))).toBe(session.token);
    expect(getToken(new Date("2026-12-28T10:15:00Z"))).toBeNull();
  });

  it("is dropped by clearSession and notifies subscribers", () => {
    const listener = vi.fn();
    const unsubscribe = subscribe(listener);
    setSession(session);
    clearSession("signed_out");
    unsubscribe();
    setSession(session);
    expect(listener.mock.calls).toEqual([[session], [null]]);
    expect(getSession()).toBe(session);
  });

  it("keeps the route and drafts across expiry, once", () => {
    setSession(session);
    rememberDraft("note:r1", "Looks fine");
    clearSession("expired", "/purchases/r1");
    expect(lastSignOutReason()).toBe("expired");
    expect(lastSignedInSubject()).toBe("approver-a");
    expect(takeReturnTo()).toBe("/purchases/r1");
    expect(takeReturnTo()).toBeNull();
    expect(takeDraft("note:r1")).toBe("Looks fine");
    expect(takeDraft("note:r1")).toBeNull();
  });

  it("forgets the route and drafts on a deliberate sign-out", () => {
    setSession(session);
    rememberDraft("note:r1", "Looks fine");
    clearSession("signed_out", "/purchases/r1");
    expect(takeReturnTo()).toBeNull();
    expect(takeDraft("note:r1")).toBeNull();
  });

  it("never writes the token to any storage API or cookie", () => {
    const writes = [
      vi.spyOn(Storage.prototype, "setItem"),
      vi.spyOn(window.indexedDB ?? { open: () => undefined }, "open"),
    ];
    setSession(session);
    rememberDraft("note:r1", "text");
    clearSession("expired", "/x");
    setSession(session);
    for (const spy of writes) {
      expect(spy).not.toHaveBeenCalled();
    }
    expect(JSON.stringify({ ...window.localStorage })).not.toContain(session.token);
    expect(JSON.stringify({ ...window.sessionStorage })).not.toContain(session.token);
    expect(document.cookie).not.toContain(session.token);
    expect(window.location.href).not.toContain(session.token);
  });
});
