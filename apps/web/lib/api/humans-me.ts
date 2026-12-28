import type { AuthorisedFetch } from "./client";

/**
 * `GET /v1/humans/me` (API_SPEC §19.10, ADR-168): who the signed-in person is and which roles
 * the server holds for them. The console uses it only to choose which screens to show
 * (ADR-171 (3)); the API still decides every request.
 *
 * Hand-written against §19.10 because the route is not yet in the generated schema (M7-00b adds
 * it). Once `openapi.json` is regenerated with it, this type can be replaced by the generated
 * one; the runtime check stays, since a screen choice should never rest on an unchecked shape.
 */
export interface HumanMe {
  readonly humanPrincipalId: string;
  readonly subject: string;
  readonly tenantId: string | null;
  /** Server-side roles; may contain roles this console does not know (§19.10). */
  readonly roles: readonly string[];
  readonly platformAdmin: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseHumanMe(body: unknown): HumanMe | null {
  if (!isRecord(body)) {
    return null;
  }
  const id = body["human_principal_id"];
  const subject = body["subject"];
  const tenantId = body["tenant_id"];
  const roles = body["roles"];
  const platformAdmin = body["platform_admin"];
  if (
    typeof id !== "string" ||
    typeof subject !== "string" ||
    (tenantId !== null && typeof tenantId !== "string") ||
    !Array.isArray(roles) ||
    !roles.every((role): role is string => typeof role === "string") ||
    typeof platformAdmin !== "boolean"
  ) {
    return null;
  }
  return { humanPrincipalId: id, subject, tenantId, roles, platformAdmin };
}

export class MalformedResponseError extends Error {
  constructor() {
    super("the API answered with an unexpected shape");
    this.name = "MalformedResponseError";
  }
}

/** Rejects with `ApiError` for a non-2xx answer and `MalformedResponseError` for a bad body. */
export async function fetchHumansMe(send: AuthorisedFetch, baseUrl = ""): Promise<HumanMe> {
  const origin = baseUrl || window.location.origin;
  const response = await send(
    new Request(new URL("/v1/humans/me", origin), {
      headers: { Accept: "application/json" },
      cache: "no-store",
    }),
  );
  const me = parseHumanMe(await response.json().catch(() => null));
  if (me === null) {
    throw new MalformedResponseError();
  }
  return me;
}
