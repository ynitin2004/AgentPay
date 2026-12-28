import type { ReactNode } from "react";

import { SessionHeader } from "./SessionHeader";

/**
 * The frame of every page (STANDARDS.md §3, CONSOLE §6, §8): a skip link as the first focusable
 * element, then the banner (with navigation), main and contentinfo landmarks.
 */
export function AppShell({ children }: { readonly children: ReactNode }) {
  return (
    <>
      <a className="skip-link" href="#main">
        Skip to main content
      </a>
      <SessionHeader />
      <main id="main" tabIndex={-1} className="site-main">
        {children}
      </main>
      <footer className="site-footer">
        <p>Synthetic data only. AgentPay moves no real money.</p>
      </footer>
    </>
  );
}
