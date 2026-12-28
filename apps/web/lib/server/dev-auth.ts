import { consolePort, devTokenServiceUrl, isLocalConsole } from "./config";
import { forward, type ForwardOptions } from "./forward";

/**
 * The dev sign-in page's path to the local token service (ADR-165 (2), CONSOLE §4.3, §4.5).
 * Exactly two routes exist: `GET /dev-auth/people` and `POST /dev-auth/tokens`. Without
 * `AGENTPAY_CONSOLE_ENVIRONMENT=local` every path answers 404, as if it did not exist. A request
 * whose `Host` is not `localhost` or `127.0.0.1` on the console port is refused with 403, so a
 * DNS-rebinding page cannot use the console as a way to the mint.
 */

const ROUTES: Readonly<Record<string, { method: string; servicePath: string }>> = {
  people: { method: "GET", servicePath: "/people" },
  tokens: { method: "POST", servicePath: "/tokens" },
};

function plain(status: number): Response {
  return new Response(null, { status, headers: { "Cache-Control": "no-store" } });
}

export function hostAllowed(host: string | null, port: string): boolean {
  return host === `localhost:${port}` || host === `127.0.0.1:${port}`;
}

export async function handleDevAuth(
  request: Request,
  path: readonly string[],
  options: ForwardOptions = {},
): Promise<Response> {
  if (!isLocalConsole()) {
    return plain(404);
  }
  const route = path.length === 1 && path[0] !== undefined ? ROUTES[path[0]] : undefined;
  if (route === undefined) {
    return plain(404);
  }
  if (request.method !== route.method) {
    return new Response(null, {
      status: 405,
      headers: { Allow: route.method, "Cache-Control": "no-store" },
    });
  }
  if (!hostAllowed(request.headers.get("host"), consolePort())) {
    return plain(403);
  }
  return forward(request, new URL(route.servicePath, devTokenServiceUrl()), options);
}
