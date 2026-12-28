"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import type { MouseEvent } from "react";

import { endSessionToRenew } from "@/lib/auth/session";

/**
 * Non-modal, polite two-minute warning (CONSOLE §4.4, WCAG 2.2.1 "extend"). The status region is
 * always rendered and is filled only when `active`, so the warning is announced when it appears
 * (4.1.3). "Sign in again" is one action: it ends the session the way an expiry does, keeping the
 * route and any unsent note, and opens the person picker with the same person preselected.
 */
export function ExpiryNotice({ active }: { readonly active: boolean }) {
  const router = useRouter();
  const renew = (event: MouseEvent<HTMLAnchorElement>) => {
    event.preventDefault();
    endSessionToRenew();
    router.push("/sign-in");
  };
  return (
    <div className="notice" role="status">
      {active ? (
        <>
          Your session ends in 2 minutes.{" "}
          <Link href="/sign-in" onClick={renew}>
            Sign in again
          </Link>
        </>
      ) : null}
    </div>
  );
}
