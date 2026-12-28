"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";

import { Money, moneyText, ShortId, UtcTime } from "@/components/purchase/display";
import { ExpiryNotice } from "@/components/shell/ExpiryNotice";
import { useModalPresence } from "@/components/shell/modal-presence";
import { ProblemNotice } from "@/components/shell/ProblemNotice";
import { useSession } from "@/components/shell/SessionProvider";
import { rememberDraft, takeDraft } from "@/lib/auth/session";
import { ApiError } from "@/lib/api/problem";
import {
  decidePurchaseRequest,
  type DecisionAction,
  type PurchaseRequest,
} from "@/lib/api/purchases";
import { describeError, type UiState } from "@/lib/ui-state";

import { decisionKeys, keepsKeyAfter } from "./intent-key";
import { ReasonCodeList } from "./ReasonCodeList";

import styles from "./decision.module.css";

export const NOTE_LIMIT = 500;
const NOTE_COUNT_FROM = 450;

/** What the detail screen shows after the dialog closes (CONSOLE §6.5 Results). */
export type DecisionOutcome =
  | {
      readonly kind: "decided";
      readonly action: DecisionAction;
      readonly purchase: PurchaseRequest;
    }
  | { readonly kind: "refused"; readonly state: UiState };

export function noteDraftKey(requestId: string): string {
  return `decision-note:${requestId}`;
}

function codePoints(text: string): number {
  return [...text].length;
}

function wait(seconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, seconds * 1000));
}

const FOCUSABLE =
  'button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

/**
 * Approve or deny with confirmation (CONSOLE §6.5): a modal dialog that restates the evidence,
 * takes an optional note, and sends the call with one `Idempotency-Key` per intent. Cancel has
 * the initial focus; Esc cancels; focus is trapped until the dialog closes and the opener then
 * gets it back (the detail screen does that).
 *
 * The console chooses only which route to call; the server decides the outcome, so a `200`
 * whose status is `DENIED` after an approve is a decision, not a failure to retry.
 */
export function DecisionDialog({
  purchase,
  action,
  owner,
  onCancel,
  onOutcome,
}: {
  readonly purchase: PurchaseRequest;
  readonly action: DecisionAction;
  /** The signed-in person; keys are kept per person (the server's key scope). */
  readonly owner: string;
  readonly onCancel: () => void;
  readonly onOutcome: (outcome: DecisionOutcome) => void;
}) {
  const { api, expiringSoon } = useSession();
  useModalPresence();
  const requestId = purchase.request_id;
  const draftKey = noteDraftKey(requestId);
  const [initialNote] = useState(() => takeDraft(draftKey));
  const [note, setNote] = useState(initialNote ?? "");
  const [submitting, setSubmitting] = useState(false);
  const [problem, setProblem] = useState<UiState | null>(null);
  const [noteError, setNoteError] = useState<string | null>(null);
  const [blocked, setBlocked] = useState(false);
  const [container] = useState(() => document.createElement("div"));
  const cancelButton = useRef<HTMLButtonElement>(null);
  const noteField = useRef<HTMLTextAreaElement>(null);
  const dialog = useRef<HTMLDivElement>(null);
  const problemRegion = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const hintId = useId();
  const errorId = useId();
  const countId = useId();

  const verb = action === "approve" ? "Approve" : "Deny";
  const confirmText = `${verb} ${moneyText(purchase.amount_minor, purchase.currency)}`;
  const noteLength = codePoints(note);

  // The dialog lives under <body>, and everything else there is made inert while it is open,
  // so neither keyboard nor assistive technology can reach the page behind it.
  useEffect(() => {
    document.body.appendChild(container);
    const madeInert: Element[] = [];
    for (const element of Array.from(document.body.children)) {
      if (element !== container && !element.hasAttribute("inert")) {
        element.setAttribute("inert", "");
        madeInert.push(element);
      }
    }
    return () => {
      for (const element of madeInert) {
        element.removeAttribute("inert");
      }
      container.remove();
    };
  }, [container]);

  useEffect(() => {
    cancelButton.current?.focus();
  }, []);

  useEffect(() => {
    if (noteError !== null) {
      noteField.current?.focus();
    }
  }, [noteError]);

  const changeNote = (text: string) => {
    setNote(text);
    setNoteError(null);
    // Kept in memory so a session expiry does not lose it (CONSOLE §4.4, WCAG 3.3.7).
    rememberDraft(draftKey, text);
  };

  const cancel = useCallback(() => {
    if (!submitting) {
      onCancel();
    }
  }, [submitting, onCancel]);

  const send = useCallback(async (): Promise<void> => {
    const intent = { requestId, action, note };
    setSubmitting(true);
    setProblem(null);
    setNoteError(null);
    let automaticRetryLeft = true;
    for (;;) {
      // Same intent, same key: a retry after a lost answer is replayed, never applied twice.
      const idempotencyKey = decisionKeys.keyFor(owner, intent);
      try {
        const decided = await decidePurchaseRequest(api, { ...intent, idempotencyKey });
        decisionKeys.discard(requestId);
        rememberDraft(draftKey, "");
        setSubmitting(false);
        onOutcome({ kind: "decided", action, purchase: decided });
        return;
      } catch (error: unknown) {
        if (!keepsKeyAfter(error)) {
          decisionKeys.discard(requestId);
        }
        const state = describeError(error);
        if (error instanceof ApiError && error.status === 401) {
          // The session has ended and the shell opens sign-in; the note stays as a draft and
          // the key stays for the same person. Nothing is re-sent until the user confirms.
          setSubmitting(false);
          return;
        }
        if (state.kind === "conflict" && state.code !== "idempotency_in_progress") {
          rememberDraft(draftKey, "");
          setSubmitting(false);
          onOutcome({ kind: "refused", state });
          return;
        }
        if (
          automaticRetryLeft &&
          (state.code === "idempotency_in_progress" || state.code === "purchase_request_busy")
        ) {
          // One automatic retry with the same key after Retry-After (CONSOLE §5).
          automaticRetryLeft = false;
          setProblem(state);
          await wait(state.retryAfterSeconds ?? 1);
          continue;
        }
        if (state.kind === "validation") {
          setProblem(null);
          setNoteError(
            "The note was not accepted. Use 1 to 500 characters on one line, with no control characters.",
          );
        } else {
          setProblem(state);
        }
        if (state.kind === "rate_limited") {
          setBlocked(true);
          setTimeout(() => setBlocked(false), (state.retryAfterSeconds ?? 1) * 1000);
        }
        setSubmitting(false);
        return;
      }
    }
  }, [api, requestId, action, note, owner, draftKey, onOutcome]);

  // Esc cancels; Tab and Shift+Tab wrap inside the dialog (the one allowed keyboard trap).
  const cancelRef = useRef(cancel);
  useEffect(() => {
    cancelRef.current = cancel;
  }, [cancel]);
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        cancelRef.current();
        return;
      }
      if (event.key !== "Tab" || dialog.current === null) {
        return;
      }
      const focusable = Array.from(dialog.current.querySelectorAll<HTMLElement>(FOCUSABLE));
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (first === undefined || last === undefined) {
        return;
      }
      const inside = dialog.current.contains(document.activeElement);
      if (event.shiftKey && (document.activeElement === first || !inside)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (document.activeElement === last || !inside)) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (problem !== null) {
      problemRegion.current?.focus();
    }
  }, [problem]);

  const retryable =
    problem !== null && (problem.kind === "failure" || problem.kind === "unavailable");
  const describedBy = [hintId, noteError !== null ? errorId : null, countId]
    .filter((id) => id !== null)
    .join(" ");

  return createPortal(
    <div className={styles.backdrop}>
      <div
        ref={dialog}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={styles.dialog}
      >
        <h2 id={titleId}>{verb} this purchase?</h2>
        {/* The header's warning is inert behind the modal; this copy is announced and reachable. */}
        <ExpiryNotice active={expiringSoon} />
        <dl className={styles.fields}>
          <dt>Merchant</dt>
          <dd>{purchase.merchant_id}</dd>
          <dt>Amount</dt>
          <dd>
            <Money amountMinor={purchase.amount_minor} currency={purchase.currency} />
          </dd>
          <dt>Agent</dt>
          <dd>
            <ShortId value={purchase.agent_id} label="agent ID" />
          </dd>
          <dt>Purpose</dt>
          <dd>{purchase.purpose}</dd>
          <dt>Reasons</dt>
          <dd>
            <ReasonCodeList codes={purchase.reason_codes} />
          </dd>
          <dt>Deadline</dt>
          <dd>{purchase.expires_at !== null ? <UtcTime value={purchase.expires_at} /> : "None"}</dd>
        </dl>
        <div className={styles.field}>
          <label htmlFor={`${titleId}-note`}>Note for the record (optional)</label>
          <textarea
            id={`${titleId}-note`}
            ref={noteField}
            value={note}
            onChange={(event) => changeNote(event.target.value)}
            aria-describedby={describedBy}
            aria-invalid={noteError !== null}
          />
          <p id={hintId} className={styles.hint}>
            Up to 500 characters. Seen by people only, never by the agent.
            {initialNote !== null ? " Your unsent note was restored." : ""}
          </p>
          {noteError !== null ? (
            <p id={errorId} className={styles.error}>
              {noteError}
            </p>
          ) : null}
          <p id={countId} className={styles.hint} aria-live="polite">
            {noteLength >= NOTE_COUNT_FROM
              ? `${String(noteLength)} of ${String(NOTE_LIMIT)} characters`
              : ""}
          </p>
        </div>
        <div ref={problemRegion} tabIndex={-1}>
          {problem !== null ? (
            <ProblemNotice
              state={problem}
              announce
              {...(retryable && !submitting ? { onRetry: () => void send() } : {})}
            />
          ) : null}
        </div>
        <div className={styles.buttons}>
          <button ref={cancelButton} type="button" onClick={cancel} disabled={submitting}>
            Cancel
          </button>
          <button
            type="button"
            className={styles.confirm}
            onClick={() => void send()}
            disabled={submitting || blocked}
            aria-busy={submitting}
          >
            {submitting ? `${verb === "Approve" ? "Approving" : "Denying"} …` : confirmText}
          </button>
        </div>
      </div>
    </div>,
    container,
  );
}
