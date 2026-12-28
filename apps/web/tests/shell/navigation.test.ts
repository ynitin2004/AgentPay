import { describe, expect, it } from "vitest";

import { landingRouteFor, navigationFor, rolesText } from "@/lib/navigation";

const labels = (roles: string[]) => navigationFor(roles).map((item) => item.label);

describe("navigation (CONSOLE §4.6)", () => {
  it("offers screens by role", () => {
    expect(labels(["approver"])).toEqual(["Queue", "Purchases", "Audit"]);
    expect(labels(["tenant_admin"])).toEqual(["Purchases", "Agents", "Audit"]);
    expect(labels(["tenant_admin", "approver"])).toEqual(["Queue", "Purchases", "Agents", "Audit"]);
    expect(labels([])).toEqual([]);
    expect(labels(["platform_admin", "auditor"])).toEqual([]);
  });

  it("lands approvers on the queue, admins on purchases, others nowhere", () => {
    expect(landingRouteFor(["tenant_admin", "approver"])).toBe("/queue");
    expect(landingRouteFor(["tenant_admin"])).toBe("/purchases");
    expect(landingRouteFor([])).toBeNull();
  });

  it("writes roles as text, tolerating unknown roles", () => {
    expect(rolesText(["tenant_admin", "approver"])).toBe("tenant admin, approver");
    expect(rolesText([])).toBe("no role");
    expect(rolesText(["auditor"])).toBe("auditor");
  });
});
