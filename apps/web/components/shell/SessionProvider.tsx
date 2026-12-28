"use client";

import { useRouter } from "next/navigation";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";

import { createApiClient, createAuthorisedFetch, type ApiClient } from "@/lib/api/client";
import { fetchHumansMe, type HumanMe } from "@/lib/api/humans-me";
import { ApiError } from "@/lib/api/problem";
import {
  clearSession,
  getSession,
  getToken,
  setSession,
  subscribe,
  type Session,
} from "@/lib/auth/session";
import { describeError, type UiState } from "@/lib/ui-state";

/** The expiry notice shows this long before `expiresAt` (CONSOLE §4.4). */
export const EXPIRY_WARNING_MS = 2 * 60 * 1000;

export type MeState =
  | { readonly status: "signed_out" }
  | { readonly status: "loading" }
  | { readonly status: "ready"; readonly me: HumanMe }
  /** `403 insufficient_role` on humans/me: a person the CLI never seeded (§4.6). */
  | { readonly status: "no_principal" }
  | { readonly status: "error"; readonly state: UiState };

export interface SessionContextValue {
  readonly session: Session | null;
  readonly me: MeState;
  readonly expiringSoon: boolean;
  /** The typed client; 401 signs out and 403 re-reads humans/me (CONSOLE §4.6, §5). */
  readonly api: ApiClient;
  readonly signIn: (session: Session) => void;
  readonly signOut: () => void;
  readonly refreshMe: () => void;
}

const SessionContext = createContext<SessionContextValue | null>(null);

export function useSession(): SessionContextValue {
  const value = useContext(SessionContext);
  if (value === null) {
    throw new Error("useSession must be used inside SessionProvider");
  }
  return value;
}

const getServerSession = (): Session | null => null;

/** The route to come back to after re-sign-in; read when the session ends, in the browser. */
function currentRoute(): string {
  return `${window.location.pathname}${window.location.search}`;
}

interface MeResult {
  readonly session: Session;
  readonly state: MeState;
}

export function SessionProvider({ children }: { readonly children: ReactNode }) {
  const router = useRouter();
  const session = useSyncExternalStore(subscribe, getSession, getServerSession);
  const [meResult, setMeResult] = useState<MeResult | null>(null);
  const [warnedFor, setWarnedFor] = useState<Session | null>(null);

  const endSession = useCallback(
    (error: ApiError) => {
      clearSession(error.code === "credential_expired" ? "expired" : "invalid", currentRoute());
      router.push("/sign-in");
    },
    [router],
  );

  // humans/me gets its own fetch: a 403 here must not trigger another re-read of humans/me.
  const meFetch = useMemo(
    () =>
      createAuthorisedFetch({
        getToken: () => getToken(),
        onError: (error) => {
          if (error.status === 401) {
            endSession(error);
          }
        },
      }),
    [endSession],
  );

  const loadMe = useCallback(() => {
    const forSession = getSession();
    if (forSession === null) {
      return;
    }
    const settle = (state: MeState) => setMeResult({ session: forSession, state });
    fetchHumansMe(meFetch).then(
      (me) => settle({ status: "ready", me }),
      (error: unknown) => {
        if (error instanceof ApiError && error.status === 401) {
          return;
        }
        if (error instanceof ApiError && error.code === "insufficient_role") {
          settle({ status: "no_principal" });
          return;
        }
        settle({ status: "error", state: describeError(error) });
      },
    );
  }, [meFetch]);

  const api = useMemo(
    () =>
      createApiClient({
        getToken: () => getToken(),
        onError: (error) => {
          if (error.status === 401) {
            endSession(error);
          } else if (error.status === 403) {
            loadMe();
          }
        },
      }),
    [endSession, loadMe],
  );

  // The first call after sign-in is humans/me (CONSOLE §4.4); its result is kept per session.
  useEffect(() => {
    if (session !== null) {
      loadMe();
    }
  }, [session, loadMe]);

  // Expiry warning, then expiry: drop the token and keep the route (CONSOLE §4.4).
  useEffect(() => {
    if (session === null) {
      return;
    }
    const remaining = session.expiresAt.getTime() - Date.now();
    const warn = setTimeout(
      () => setWarnedFor(session),
      Math.max(0, remaining - EXPIRY_WARNING_MS),
    );
    const expire = setTimeout(
      () => {
        clearSession("expired", currentRoute());
        router.push("/sign-in");
      },
      Math.max(0, remaining),
    );
    return () => {
      clearTimeout(warn);
      clearTimeout(expire);
    };
  }, [session, router]);

  const signIn = useCallback((next: Session) => {
    setSession(next);
  }, []);

  const signOut = useCallback(() => {
    clearSession("signed_out");
    router.push("/");
  }, [router]);

  const me = useMemo<MeState>(() => {
    if (session === null) {
      return { status: "signed_out" };
    }
    return meResult !== null && meResult.session === session
      ? meResult.state
      : { status: "loading" };
  }, [session, meResult]);
  const expiringSoon = session !== null && warnedFor === session;

  const value = useMemo<SessionContextValue>(
    () => ({ session, me, expiringSoon, api, signIn, signOut, refreshMe: loadMe }),
    [session, me, expiringSoon, api, signIn, signOut, loadMe],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}
