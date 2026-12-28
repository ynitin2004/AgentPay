import { lastSignOutReason, subscribe } from "@/lib/auth/session";
import { ApiError } from "@/lib/api/problem";
import type { DecisionAction } from "@/lib/api/purchases";

/**
 * One `Idempotency-Key` per intent = (request, action, note) (CONSOLE §6.5, API_SPEC §16.7).
 *
 * A retry of the same intent sends the same key, so a response lost in transit is replayed by
 * the server and never applied twice. A changed note or action is a new intent with a new key
 * (the old key would get `409 idempotency_key_conflict`). Keys live in page memory only: never
 * in storage, logs or URLs. The key's scope on the server is the human principal, so a
 * re-sign-in as the same person keeps it and another person never reuses it.
 */

export interface DecisionIntent {
  readonly requestId: string;
  readonly action: DecisionAction;
  /** The exact note as it will be sent; "" for none. */
  readonly note: string;
}

export interface IntentKeyStore {
  /** The key for this intent: the kept one when the intent is unchanged, else a new one. */
  keyFor(owner: string, intent: DecisionIntent): string;
  /** Forgets the key for a request after a definitive answer. */
  discard(requestId: string): void;
  /** Forgets every key (deliberate sign-out). */
  clear(): void;
}

interface Entry extends DecisionIntent {
  readonly owner: string;
  readonly key: string;
}

export function createIntentKeyStore(
  newKey: () => string = () => crypto.randomUUID(),
): IntentKeyStore {
  const entries = new Map<string, Entry>();
  return {
    keyFor(owner, intent) {
      for (const [requestId, entry] of entries) {
        if (entry.owner !== owner) {
          entries.delete(requestId);
        }
      }
      const kept = entries.get(intent.requestId);
      if (kept !== undefined && kept.action === intent.action && kept.note === intent.note) {
        return kept.key;
      }
      const entry: Entry = { ...intent, owner, key: newKey() };
      entries.set(intent.requestId, entry);
      return entry.key;
    },
    discard(requestId) {
      entries.delete(requestId);
    },
    clear() {
      entries.clear();
    },
  };
}

/**
 * Whether a failed call leaves the intent open for a retry with the same key (§6.5 rule 2):
 * network failures, `5xx`, `409 idempotency_in_progress`, `429` and `401` (the user signs in
 * again and confirms again). Every other answer is definitive (rule 4) and the key is dropped.
 */
export function keepsKeyAfter(error: unknown): boolean {
  if (!(error instanceof ApiError)) {
    return true;
  }
  if (error.status >= 500 || error.status === 429 || error.status === 401) {
    return true;
  }
  return error.status === 409 && error.code === "idempotency_in_progress";
}

/** The console's one store. Cleared on a deliberate sign-out, kept across a session expiry. */
export const decisionKeys: IntentKeyStore = createIntentKeyStore();

subscribe((session) => {
  if (session === null && lastSignOutReason() === "signed_out") {
    decisionKeys.clear();
  }
});
