import createClient, { type Client } from "openapi-fetch";

import { ApiError, apiErrorFromResponse } from "./problem";
import type { paths } from "./schema";

/**
 * The typed API client. Paths, parameters and bodies come from `schema.d.ts`, generated from
 * the API's OpenAPI document (`make web-api`, or `npm run api:types` after the export).
 *
 * Calls go to the console's own origin under `/v1/...`; the Next.js server forwards them to the
 * API (ADR-165), so `baseUrl` is empty in the browser. The bearer token is read from `getToken`
 * on every call and is never logged or put in an error. A non-2xx answer is passed to `onError`
 * and then rejects with `ApiError` (see `problem.ts`), so a resolved call always carries `data`.
 */
export type ApiClient = Client<paths>;
export type AuthorisedFetch = (request: Request) => Promise<Response>;

export interface ApiClientOptions {
  /** Returns the current human token, or null when signed out. */
  readonly getToken: () => string | null;
  /** Empty (same origin) in the browser; absolute in tests. */
  readonly baseUrl?: string;
  readonly fetch?: (request: Request) => Promise<Response>;
  /** Sees every API error before the call rejects; the session reacts to 401 and 403 here. */
  readonly onError?: (error: ApiError) => void;
}

/** `fetch` with the bearer token attached and non-2xx answers turned into `ApiError`. */
export function createAuthorisedFetch(options: ApiClientOptions): AuthorisedFetch {
  const send = options.fetch ?? ((request: Request) => globalThis.fetch(request));
  return async (request: Request): Promise<Response> => {
    const token = options.getToken();
    if (token !== null) {
      request.headers.set("Authorization", `Bearer ${token}`);
    } else {
      request.headers.delete("Authorization");
    }
    const response = await send(request);
    if (!response.ok) {
      const error = await apiErrorFromResponse(response);
      options.onError?.(error);
      throw error;
    }
    return response;
  };
}

export function createApiClient(options: ApiClientOptions): ApiClient {
  return createClient<paths>({
    baseUrl: options.baseUrl ?? "",
    fetch: createAuthorisedFetch(options),
    // API responses are never cached in the browser (API_SPEC §1.1, CONSOLE §4.4).
    cache: "no-store",
  });
}
