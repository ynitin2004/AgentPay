/**
 * The dev token service's answers (ADR-164, CONSOLE §4.3). Its roles and tenant name are display
 * labels to help pick a person, never authority (CONSOLE §1 rule 3).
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
  if (!isRecord(value)) {
    return null;
  }
  const { subject, roles } = value;
  const tenantName = value["tenant_name"] ?? null;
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

/** A bare array or `{"data": [...]}`; null when any entry is malformed. */
export function parsePeople(body: unknown): Person[] | null {
  const list = Array.isArray(body) ? body : isRecord(body) ? body["data"] : null;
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
  const token = body["token"];
  const expiresAt = body["expires_at"];
  if (typeof token !== "string" || token === "" || typeof expiresAt !== "string") {
    return null;
  }
  const expires = new Date(expiresAt);
  return Number.isNaN(expires.getTime()) ? null : { token, expiresAt: expires };
}
