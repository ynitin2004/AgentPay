"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { useSession } from "@/components/shell/SessionProvider";
import { lastSignedInSubject, lastSignOutReason, takeReturnTo } from "@/lib/auth/session";
import { rolesText } from "@/lib/navigation";

import { parseIssuedToken, parsePeople, type Person } from "./people";

type ListState =
  | { readonly status: "loading" }
  | { readonly status: "ready"; readonly people: Person[] }
  | { readonly status: "unreachable" };

const REASON_MESSAGES = {
  expired: "Your session expired. Sign in again.",
  invalid: "Your session is not valid. Sign in again.",
} as const;

const UNREACHABLE =
  "The local sign-in service is not running. Start the stack with the local profile.";

/**
 * The person picker (CONSOLE §6.1): a radio group of the people the admin CLI seeded, fetched
 * through `/dev-auth/people`; "Sign in" asks `/dev-auth/tokens` for a token and keeps it in page
 * memory only. The token is never displayed, logged or put in the URL.
 */
export function SignInForm() {
  const router = useRouter();
  const { signIn } = useSession();
  const [list, setList] = useState<ListState>({ status: "loading" });
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [notice] = useState<string | null>(() => {
    const reason = lastSignOutReason();
    return reason === "expired" || reason === "invalid" ? REASON_MESSAGES[reason] : null;
  });
  const alertRef = useRef<HTMLDivElement>(null);

  const loadPeople = useCallback(async (): Promise<void> => {
    setList({ status: "loading" });
    try {
      const response = await fetch("/dev-auth/people", {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      const people = response.ok ? parsePeople(await response.json()) : null;
      if (people === null) {
        setList({ status: "unreachable" });
        return;
      }
      setList({ status: "ready", people });
      setSelected((current) => {
        const preferred = current ?? lastSignedInSubject();
        return people.some((person) => person.subject === preferred) ? preferred : null;
      });
    } catch {
      setList({ status: "unreachable" });
    }
  }, []);

  useEffect(() => {
    // Fetching on mount is the purpose of this effect; state is set after the response.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadPeople();
  }, [loadPeople]);

  useEffect(() => {
    if (error !== null) {
      alertRef.current?.focus();
    }
  }, [error]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (selected === null) {
      setError("Choose a person to sign in as.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const response = await fetch("/dev-auth/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ subject: selected }),
        cache: "no-store",
      });
      if (response.status === 404) {
        setError("That person is no longer seeded.");
        await loadPeople();
        return;
      }
      const issued = response.ok ? parseIssuedToken(await response.json()) : null;
      if (issued === null) {
        setError(UNREACHABLE);
        return;
      }
      signIn({ token: issued.token, expiresAt: issued.expiresAt, subject: selected });
      router.push(takeReturnTo() ?? "/");
    } catch {
      setError(UNREACHABLE);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <>
      {notice !== null ? <p className="notice">{notice}</p> : null}
      <div ref={alertRef} role="alert" tabIndex={-1} className="alert-region">
        {error}
      </div>
      {list.status === "loading" ? <p aria-busy="true">Loading people …</p> : null}
      {list.status === "unreachable" ? (
        <>
          <p>{UNREACHABLE}</p>
          <button type="button" onClick={() => void loadPeople()}>
            Try again
          </button>
        </>
      ) : null}
      {list.status === "ready" && list.people.length === 0 ? (
        <p>
          No people are seeded yet. Seed one with the admin CLI (<code>grant-role</code>).
        </p>
      ) : null}
      {list.status === "ready" && list.people.length > 0 ? (
        <form onSubmit={(event) => void submit(event)}>
          <fieldset>
            <legend>Sign in as</legend>
            {list.people.map((person) => (
              <div key={person.subject} className="person-option">
                <input
                  type="radio"
                  id={`person-${person.subject}`}
                  name="subject"
                  value={person.subject}
                  checked={selected === person.subject}
                  onChange={() => setSelected(person.subject)}
                />
                <label htmlFor={`person-${person.subject}`}>
                  {person.subject}: {person.tenantName ?? "no tenant"}, {rolesText(person.roles)}
                </label>
              </div>
            ))}
          </fieldset>
          <button type="submit" disabled={submitting}>
            Sign in
          </button>
        </form>
      ) : null}
    </>
  );
}
