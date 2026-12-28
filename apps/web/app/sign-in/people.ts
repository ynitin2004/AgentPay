/**
 * The dev token service's answers (ADR-164, CONSOLE §4.3). Its roles and tenant name are display
 * labels to help pick a person, never authority (CONSOLE §1 rule 3).
 *
 * `GET /people`  -> `{"data": [{"subject", "tenant_name" (string or null), "roles"}]}`
 * `POST /tokens` -> `{"access_token", "token_type": "Bearer", "expires_at" (RFC 3339 UTC)}`
 */
export interface Person {
  readonly subject: string;
  readonly tenantName: string | null;
  readonly roles: readonly string[];
}

export interface IssuedToken {
  readonly token: string;
  readonly expiresAt: Date;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parsePerson(value: unknown): Person | null {
  if (!isRecord(value) || !("tenant_name" in value)) {
    return null;
  }
  const { subject, roles } = value;
  const tenantName = value["tenant_name"];
  if (
    typeof subject !== "string" ||
    (tenantName !== null && typeof tenantName !== "string") ||
    !Array.isArray(roles) ||
    !roles.every((role): role is string => typeof role === "string")
  ) {
    return null;
  }
  return { subject, tenantName, roles };
}

/** `{"data": [...]}` only; null when the envelope is missing or any entry is malformed. */
export function parsePeople(body: unknown): Person[] | null {
  const list = isRecord(body) ? body["data"] : null;
  if (!Array.isArray(list)) {
    return null;
  }
  const people = list.map(parsePerson);
  return people.every((person): person is Person => person !== null) ? people : null;
}

export function parseIssuedToken(body: unknown): IssuedToken | null {
  if (!isRecord(body)) {
    return null;
  }
  const accessToken = body["access_token"];
  const tokenType = body["token_type"];
  const expiresAt = body["expires_at"];
  if (
    typeof accessToken !== "string" ||
    accessToken === "" ||
    typeof tokenType !== "string" ||
    tokenType.toLowerCase() !== "bearer" ||
    typeof expiresAt !== "string"
  ) {
    return null;
  }
  const expires = new Date(expiresAt);
  return Number.isNaN(expires.getTime()) ? null : { token: accessToken, expiresAt: expires };
}
