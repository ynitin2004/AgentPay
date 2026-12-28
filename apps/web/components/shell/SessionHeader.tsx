"use client";

import Link from "next/link";

import { formatUtc, toRfc3339Utc } from "@/lib/format/time";
import { navigationFor, rolesText } from "@/lib/navigation";

import { ExpiryNotice } from "./ExpiryNotice";
import { useModalOpen } from "./modal-presence";
import { useSession } from "./SessionProvider";

/**
 * The banner of every page (CONSOLE §6): product name, the navigation the roles allow, and for a
 * signed-in person their subject, roles and shortened tenant ID from humans/me, the session end
 * time in UTC, and sign-out.
 */
export function SessionHeader() {
  const { session, me, expiringSoon, signOut } = useSession();
  const modalOpen = useModalOpen();
  const roles = me.status === "ready" ? me.me.roles : [];
  const items = navigationFor(roles);
  return (
    <header className="site-header">
      <p className="product-name">
        <Link href="/">AgentPay console</Link>
      </p>
      {items.length > 0 ? (
        <nav aria-label="Main">
          <ul className="nav-list">
            {items.map((item) => (
              <li key={item.href}>
                <Link href={item.href}>{item.label}</Link>
              </li>
            ))}
          </ul>
        </nav>
      ) : null}
      {session !== null ? (
        <div className="identity">
          {me.status === "ready" ? (
            <p>
              Signed in as <strong>{me.me.subject}</strong> ({rolesText(me.me.roles)})
              {me.me.tenantId !== null ? (
                <>
                  {" "}
                  in tenant{" "}
                  <span title={me.me.tenantId} aria-label={`tenant ${me.me.tenantId}`}>
                    {me.me.tenantId.slice(0, 8)}
                  </span>
                </>
              ) : null}
            </p>
          ) : null}
          <p>
            Session ends{" "}
            <time dateTime={toRfc3339Utc(session.expiresAt)}>{formatUtc(session.expiresAt)}</time>
          </p>
          <button type="button" onClick={signOut}>
            Sign out
          </button>
        </div>
      ) : null}
      {/* While a modal is open the header is inert, so the dialog shows the warning instead. */}
      {session !== null ? <ExpiryNotice active={expiringSoon && !modalOpen} /> : null}
    </header>
  );
}
