import { describe, expect, it } from "vitest";

import { parseIssuedToken, parsePeople } from "@/app/sign-in/people";

describe("parsePeople", () => {
  const person = { subject: "approver-a", tenant_name: "Acme", roles: ["approver"] };

  it("accepts a bare array or a data envelope", () => {
    const expected = [{ subject: "approver-a", tenantName: "Acme", roles: ["approver"] }];
    expect(parsePeople([person])).toEqual(expected);
    expect(parsePeople({ data: [person] })).toEqual(expected);
  });

  it("accepts a person with no tenant and no role", () => {
    expect(parsePeople([{ subject: "nobody", tenant_name: null, roles: [] }])).toEqual([
      { subject: "nobody", tenantName: null, roles: [] },
    ]);
  });

  it("refuses the list when any entry is malformed", () => {
    expect(parsePeople([person, { subject: 1, roles: [] }])).toBeNull();
    expect(parsePeople([{ ...person, roles: "approver" }])).toBeNull();
    expect(parsePeople("nope")).toBeNull();
  });
});

describe("parseIssuedToken", () => {
  it("parses the token and expiry", () => {
    const issued = parseIssuedToken({ token: "a.b.c", expires_at: "2026-12-28T10:15:00Z" });
    expect(issued?.token).toBe("a.b.c");
    expect(issued?.expiresAt.toISOString()).toBe("2026-12-28T10:15:00.000Z");
  });

  it("refuses an empty token or a bad expiry", () => {
    expect(parseIssuedToken({ token: "", expires_at: "2026-12-28T10:15:00Z" })).toBeNull();
    expect(parseIssuedToken({ token: "a.b.c", expires_at: "soon" })).toBeNull();
    expect(parseIssuedToken({ token: "a.b.c" })).toBeNull();
  });
});
