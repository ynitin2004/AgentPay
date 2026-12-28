import type { Metadata } from "next";

import { HomeLanding } from "@/components/shell/HomeLanding";
import { isLocalConsole } from "@/lib/server/config";

// The root layout's title template applies to child segments only, not to this page.
export const metadata: Metadata = { title: { absolute: "Home — AgentPay console" } };

// Whether dev sign-in exists is read per request (ADR-165 (2)), not fixed at build time.
export const dynamic = "force-dynamic";

export default function HomePage() {
  return <HomeLanding signInAvailable={isLocalConsole()} />;
}
