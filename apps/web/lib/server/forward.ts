/**
 * Same-origin forwarding (ADR-165 (1), CONSOLE §4.4). The browser calls only the console's own
 * origin; this passes the request on with method, path, query and body bytes unchanged. Headers
 * cross in either direction only through an allow-list, so the forwarder cannot add authority:
 * cookies and every unlisted header are dropped. It parses no body, retries nothing, keeps no
 * state, and logs method, path and status only (never a header, query or body).
 */

const REQUEST_HEADERS = [
  "authorization",
  "content-type",
  "accept",
  "idempotency-key",
  "x-correlation-id",
];
const RESPONSE_HEADERS = ["content-type", "cache-control", "x-correlation-id", "retry-after"];

/** No answer within this many milliseconds counts as unreachable (ADR-165 (1)). */
export const UPSTREAM_TIMEOUT_MS = 10_000;

export type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
export type ForwardLog = (entry: { method: string; path: string; status: number }) => void;

/** One JSON line on stdout; the fields are the only ones ever logged. */
export const writeForwardLog: ForwardLog = (entry) => {
  process.stdout.write(`${JSON.stringify({ event: "console.forward", ...entry })}\n`);
};

export interface ForwardOptions {
  readonly fetchImpl?: Fetch;
  readonly log?: ForwardLog;
  readonly timeoutMs?: number;
}

/** The console's own problem for a dead or silent upstream: a console code, not an API code. */
export function upstreamUnavailable(): Response {
  return new Response(
    JSON.stringify({
      type: "urn:agentpay:console:problem:upstream-unavailable",
      title: "Upstream unavailable",
      status: 502,
      detail: "The console could not reach the service behind it.",
      code: "upstream_unavailable",
    }),
    {
      status: 502,
      headers: { "Content-Type": "application/problem+json", "Cache-Control": "no-store" },
    },
  );
}

function pick(source: Headers, allowed: readonly string[]): Headers {
  const picked = new Headers();
  for (const name of allowed) {
    const value = source.get(name);
    if (value !== null) {
      picked.set(name, value);
    }
  }
  return picked;
}

export async function forward(
  request: Request,
  target: URL,
  options: ForwardOptions = {},
): Promise<Response> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const log = options.log ?? writeForwardLog;
  const path = new URL(request.url).pathname;
  const hasBody = request.method !== "GET" && request.method !== "HEAD";
  let response: Response;
  try {
    const upstream = await fetchImpl(target, {
      method: request.method,
      headers: pick(request.headers, REQUEST_HEADERS),
      body: hasBody ? await request.arrayBuffer() : null,
      redirect: "manual",
      cache: "no-store",
      signal: AbortSignal.timeout(options.timeoutMs ?? UPSTREAM_TIMEOUT_MS),
    });
    const noBody = upstream.status === 204 || upstream.status === 304 || request.method === "HEAD";
    response = new Response(noBody ? null : await upstream.arrayBuffer(), {
      status: upstream.status,
      headers: pick(upstream.headers, RESPONSE_HEADERS),
    });
  } catch {
    response = upstreamUnavailable();
  }
  log({ method: request.method, path, status: response.status });
  return response;
}

/** The API URL for a console request under `/v1/`: the same path and query on `base`'s origin. */
export function apiTarget(request: Request, base: string): URL {
  const incoming = new URL(request.url);
  return new URL(`${incoming.pathname}${incoming.search}`, base);
}
