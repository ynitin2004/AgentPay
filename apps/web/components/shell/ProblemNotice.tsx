"use client";

import { useState } from "react";

import type { UiState } from "@/lib/ui-state";

/**
 * An error state (CONSOLE §5, §7): the message, the correlation ID with a copy button, and an
 * optional retry. `role="alert"` for errors the user's own action caused; otherwise a plain
 * region, so background failures are not announced over what the user is doing.
 */
export function ProblemNotice({
  state,
  onRetry,
  announce = false,
}: {
  readonly state: UiState;
  readonly onRetry?: () => void;
  readonly announce?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const copy = (reference: string) => {
    navigator.clipboard.writeText(reference).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  };
  return (
    <div className="problem" role={announce ? "alert" : undefined}>
      <p>{state.message}</p>
      {state.correlationId !== null ? (
        <p className="problem-reference">
          Quote this reference when reporting the problem: <code>{state.correlationId}</code>{" "}
          <button type="button" onClick={() => copy(state.correlationId ?? "")}>
            Copy reference
          </button>
          <span role="status">{copied ? " Copied." : ""}</span>
        </p>
      ) : null}
      {onRetry ? (
        <button type="button" onClick={onRetry}>
          Try again
        </button>
      ) : null}
    </div>
  );
}
