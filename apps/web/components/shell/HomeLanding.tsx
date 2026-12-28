"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect } from "react";

import { landingRouteFor } from "@/lib/navigation";

import { ProblemNotice } from "./ProblemNotice";
import { useSession } from "./SessionProvider";

/**
 * Home: signed out, an introduction and the way to sign in; signed in, the first screen the
 * roles allow (CONSOLE §4.6), or "No access yet" when there is none.
 */
export function HomeLanding({ signInAvailable }: { readonly signInAvailable: boolean }) {
  const { session, me, signOut, refreshMe } = useSession();
  const router = useRouter();
  const landing = me.status === "ready" ? landingRouteFor(me.me.roles) : null;

  useEffect(() => {
    if (landing !== null) {
      router.replace(landing);
    }
  }, [landing, router]);

  if (session === null) {
    return (
      <>
        <h1>AgentPay approval console</h1>
        <p>
          Review purchase requests that AI agents have proposed, and approve or deny them. Every
          decision is made and enforced by the AgentPay backend; this console only shows what the
          backend allows you to see.
        </p>
        {signInAvailable ? (
          <p>
            <Link href="/sign-in">Sign in</Link>
          </p>
        ) : (
          <p>Sign-in is not available in this environment.</p>
        )}
      </>
    );
  }
  if (me.status === "error") {
    return (
      <>
        <h1>AgentPay approval console</h1>
        <ProblemNotice state={me.state} onRetry={refreshMe} />
      </>
    );
  }
  if (me.status === "no_principal" || (me.status === "ready" && landing === null)) {
    return (
      <>
        <h1>No access yet</h1>
        <p>
          You are signed in, but you have no role in an organisation. Roles are granted by an
          administrator.
        </p>
        <button type="button" onClick={signOut}>
          Sign out
        </button>
      </>
    );
  }
  return (
    <>
      <h1>AgentPay approval console</h1>
      <p aria-busy="true">Loading …</p>
    </>
  );
}
