import { describe, expect, it } from "vitest";

import { parseIssuedToken, parsePeople } from "@/app/sign-in/people";

describe("parsePeople", () => {
  const person = { subject: "approver-a", tenant_name: "Acme", roles: ["approver"] };

  it("accepts the data envelope the token service returns", () => {
    expect(parsePeople({ data: [person] })).toEqual([
      { subject: "approver-a", tenantName: "Acme", roles: ["approver"] },
    ]);
    expect(parsePeople({ data: [] })).toEqual([]);
  });

  it("accepts a person with no tenant and no role", () => {
    expect(parsePeople({ data: [{ subject: "nobody", tenant_name: null, roles: [] }] })).toEqual([
      { subject: "nobody", tenantName: null, roles: [] },
    ]);
  });

  it("refuses a bare array or a missing envelope", () => {
    expect(parsePeople([person])).toBeNull();
    expect(parsePeople({ people: [person] })).toBeNull();
    expect(parsePeople("nope")).toBeNull();
  });

  it("refuses the list when any entry is malformed", () => {
    expect(
      parsePeople({ data: [person, { subject: 1, tenant_name: null, roles: [] }] }),
    ).toBeNull();
    expect(parsePeople({ data: [{ ...person, roles: "approver" }] })).toBeNull();
    expect(parsePeople({ data: [{ subject: "x", roles: [] }] })).toBeNull();
    expect(parsePeople({ data: [{ ...person, tenant_name: 7 }] })).toBeNull();
  });
});

describe("parseIssuedToken", () => {
  const issuedBody = {
    access_token: "a.b.c",
    token_type: "Bearer",
    expires_at: "2026-12-28T10:15:00Z",
  };

  it("parses the access token and expiry", () => {
    const issued = parseIssuedToken(issuedBody);
    expect(issued?.token).toBe("a.b.c");
    expect(issued?.expiresAt.toISOString()).toBe("2026-12-28T10:15:00.000Z");
  });

  it("compares the token type without regard to case", () => {
    expect(parseIssuedToken({ ...issuedBody, token_type: "bearer" })?.token).toBe("a.b.c");
  });

  it("refuses the old token field", () => {
    expect(parseIssuedToken({ token: "a.b.c", expires_at: "2026-12-28T10:15:00Z" })).toBeNull();
  });

  it("refuses a missing or non-Bearer token type", () => {
    expect(parseIssuedToken({ ...issuedBody, token_type: undefined })).toBeNull();
    expect(parseIssuedToken({ ...issuedBody, token_type: "MAC" })).toBeNull();
  });

  it("refuses an empty token or a bad expiry", () => {
    expect(parseIssuedToken({ ...issuedBody, access_token: "" })).toBeNull();
    expect(parseIssuedToken({ ...issuedBody, expires_at: "soon" })).toBeNull();
    expect(parseIssuedToken({ ...issuedBody, expires_at: undefined })).toBeNull();
  });
});
