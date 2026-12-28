import type { Metadata } from "next";
import { notFound } from "next/navigation";

import { isLocalConsole } from "@/lib/server/config";

import { SignInForm } from "./SignInForm";

export const metadata: Metadata = { title: "Sign in" };

// Read the environment per request, not at build time (ADR-165 (2), CONSOLE §4.5 (3)).
export const dynamic = "force-dynamic";

/** Dev sign-in (CONSOLE §6.1): exists only with AGENTPAY_CONSOLE_ENVIRONMENT=local. */
export default function SignInPage() {
  if (!isLocalConsole()) {
    notFound();
  }
  return (
    <>
      <p className="notice" role="note">
        Local development sign-in. Not available in hosted environments.
      </p>
      <h1>Sign in</h1>
      <SignInForm />
    </>
  );
}
