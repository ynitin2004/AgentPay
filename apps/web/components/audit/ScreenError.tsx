"use client";

import Link from "next/link";

import { ProblemNotice } from "@/components/shell/ProblemNotice";
import { useSession } from "@/components/shell/SessionProvider";
import { navigationFor } from "@/lib/navigation";
import type { UiState } from "@/lib/ui-state";

/**
 * A screen's error state (CONSOLE §5, §7). `403 insufficient_role` is never retried and links to
 * the screens the person may still reach (from humans/me, cosmetic); `404` links back to the list.
 * Other errors offer `onRetry`.
 */
export function ScreenError({
  state,
  onRetry,
  currentHref,
  back,
}: {
  readonly state: UiState;
  readonly onRetry?: () => void;
  /** The navigation entry of this screen, left out of the "still reachable" links. */
  readonly currentHref: string;
  readonly back?: { readonly href: string; readonly label: string };
}) {
  const { me } = useSession();
  if (state.kind === "no_access") {
    const reachable = navigationFor(me.status === "ready" ? me.me.roles : []).filter(
      (item) => item.href !== currentHref,
    );
    return (
      <>
        <ProblemNotice state={state} />
        {reachable.length > 0 ? (
          <nav aria-label="Pages you can open">
            <ul>
              {reachable.map((item) => (
                <li key={item.href}>
                  <Link href={item.href}>{item.label}</Link>
                </li>
              ))}
            </ul>
          </nav>
        ) : null}
      </>
    );
  }
  if (state.kind === "not_found") {
    return (
      <>
        <ProblemNotice state={state} />
        {back ? (
          <p>
            <Link href={back.href}>{back.label}</Link>
          </p>
        ) : null}
      </>
    );
  }
  const retryable = state.kind !== "sign_in" && state.kind !== "agent_principal";
  return retryable && onRetry ? (
    <ProblemNotice state={state} onRetry={onRetry} />
  ) : (
    <ProblemNotice state={state} />
  );
}

/** What a console page shows while nobody is signed in (a reload drops the in-memory token). */
export function SignedOutNotice() {
  return (
    <p>
      You are signed out. <Link href="/">Go to the start page to sign in.</Link>
    </p>
  );
}
