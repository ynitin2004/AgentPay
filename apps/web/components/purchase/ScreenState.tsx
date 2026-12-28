"use client";

import Link from "next/link";

import { ProblemNotice } from "@/components/shell/ProblemNotice";
import { useSession } from "@/components/shell/SessionProvider";
import { navigationFor } from "@/lib/navigation";
import { describeError } from "@/lib/ui-state";

/**
 * The non-data states of a screen (CONSOLE §5, §7): signed out, no access (with the screens the
 * person may still reach), and every other error through the shell's `ProblemNotice`.
 */

export function SignedOutNotice() {
  return (
    <p>
      You are not signed in. <Link href="/">Go to the start page to sign in.</Link>
    </p>
  );
}

/** `403 insufficient_role`: the screen's own wording, never retried, links elsewhere. */
export function NoAccessNotice({
  message,
  currentHref,
}: {
  readonly message: string;
  readonly currentHref: string;
}) {
  const { me } = useSession();
  const roles = me.status === "ready" ? me.me.roles : [];
  const elsewhere = navigationFor(roles).filter((item) => item.href !== currentHref);
  return (
    <div className="problem">
      <p>{message} Roles are granted by an administrator.</p>
      {elsewhere.length > 0 ? (
        <>
          <p>You can still open:</p>
          <ul>
            {elsewhere.map((item) => (
              <li key={item.href}>
                <Link href={item.href}>{item.label}</Link>
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}

/**
 * A failed load: `403 insufficient_role` as `NoAccessNotice`, everything else as §5 says, with a
 * retry where retrying can help.
 */
export function LoadError({
  error,
  noAccessMessage,
  currentHref,
  onRetry,
  backLink,
}: {
  readonly error: unknown;
  readonly noAccessMessage: string;
  readonly currentHref: string;
  readonly onRetry: () => void;
  readonly backLink?: { readonly href: string; readonly label: string };
}) {
  const state = describeError(error);
  if (state.kind === "no_access") {
    return <NoAccessNotice message={noAccessMessage} currentHref={currentHref} />;
  }
  const retryable =
    state.kind === "failure" ||
    state.kind === "unavailable" ||
    state.kind === "rate_limited" ||
    state.kind === "invalid_cursor";
  return (
    <>
      <ProblemNotice state={state} {...(retryable ? { onRetry } : {})} />
      {backLink !== undefined && state.kind === "not_found" ? (
        <p>
          <Link href={backLink.href}>{backLink.label}</Link>
        </p>
      ) : null}
    </>
  );
}
