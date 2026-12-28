import type { Metadata } from "next";
import type { ReactNode } from "react";

import { AppShell } from "@/components/shell/AppShell";
import { SessionProvider } from "@/components/shell/SessionProvider";

import "./globals.css";

export const metadata: Metadata = {
  title: { default: "AgentPay console", template: "%s — AgentPay console" },
  description: "Approval console for AgentPay Gateway (synthetic data only).",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { readonly children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <SessionProvider>
          <AppShell>{children}</AppShell>
        </SessionProvider>
      </body>
    </html>
  );
}
