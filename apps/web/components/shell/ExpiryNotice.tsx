"use client";

import Link from "next/link";

/** Non-modal, polite two-minute warning (CONSOLE §4.4, WCAG 2.2.1 "extend"). */
export function ExpiryNotice() {
  return (
    <div className="notice" role="status">
      Your session ends in 2 minutes. <Link href="/sign-in">Sign in again</Link>
    </div>
  );
}
