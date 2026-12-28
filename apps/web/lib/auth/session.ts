/**
 * The signed-in human's session, held in page memory only (ADR-165 (3), CONSOLE §1 rule 8,
 * §4.4): never in localStorage, sessionStorage, IndexedDB, a cookie, a URL or a service worker. A
 * reload or a new tab loses it and returns to sign-in.
 *
 * Module state is per JavaScript realm. On the server a module is shared by every request, so
 * holding a session there would leak it between people: `setSession` refuses outside a browser.
 */

export interface Session {
  readonly token: string;
  /** From the token service's response; the console never decodes the token. */
  readonly expiresAt: Date;
  /** The person picked on the sign-in page, to preselect on re-sign-in. Not authority. */
  readonly subject: string;
}

/** Why the last session ended; the sign-in page words its message from it (CONSOLE §5). */
export type SignOutReason = "signed_out" | "expired" | "invalid";

type Listener = (session: Session | null) => void;

let current: Session | null = null;
let lastReason: SignOutReason | null = null;
let lastSubject: string | null = null;
let returnTo: string | null = null;
const drafts = new Map<string, string>();
const listeners = new Set<Listener>();

function notify(): void {
  for (const listener of listeners) {
    listener(current);
  }
}

export function setSession(session: Session): void {
  if (typeof window === "undefined") {
    throw new Error("a session can only be held in the browser");
  }
  current = session;
  lastSubject = session.subject;
  lastReason = null;
  notify();
}

export function getSession(): Session | null {
  return current;
}

/** The token for the next call, or null when signed out or past `expiresAt`. */
export function getToken(now: Date = new Date()): string | null {
  if (current === null || current.expiresAt.getTime() <= now.getTime()) {
    return null;
  }
  return current.token;
}

/**
 * Drops the token. `expired` and `invalid` keep the route to return to and any unsent drafts
 * (CONSOLE §4.4, WCAG 3.3.7); `signed_out` clears them, as nothing should survive a deliberate
 * sign-out or a switch of person.
 */
export function clearSession(reason: SignOutReason, route: string | null = null): void {
  current = null;
  lastReason = reason;
  if (reason === "signed_out") {
    returnTo = null;
    drafts.clear();
  } else {
    returnTo = route;
  }
  notify();
}

/** The route to come back to after re-sign-in; read when the session ends, in the browser. */
export function currentRoute(): string {
  return `${window.location.pathname}${window.location.search}`;
}

/**
 * Ends the session on purpose to sign in again before it runs out (CONSOLE §4.4, WCAG 2.2.1
 * "extend"): like an expiry, it keeps the route and any unsent drafts for after sign-in.
 */
export function endSessionToRenew(): void {
  clearSession("expired", currentRoute());
}

export function lastSignOutReason(): SignOutReason | null {
  return lastReason;
}

/** The subject of the last session, to preselect on the sign-in page. */
export function lastSignedInSubject(): string | null {
  return lastSubject;
}

/** The route to reopen after sign-in, once; null when there is none. */
export function takeReturnTo(): string | null {
  const route = returnTo;
  returnTo = null;
  return route;
}

/** Keeps unsent text (e.g. an approval note) in memory across a re-sign-in. */
export function rememberDraft(key: string, text: string): void {
  if (text === "") {
    drafts.delete(key);
  } else {
    drafts.set(key, text);
  }
}

/** The kept text for `key`, once; null when there is none. */
export function takeDraft(key: string): string | null {
  const text = drafts.get(key) ?? null;
  drafts.delete(key);
  return text;
}

export function subscribe(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
