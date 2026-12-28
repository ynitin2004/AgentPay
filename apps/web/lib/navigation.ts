/**
 * Which screens the console offers for a set of server-side roles (CONSOLE §4.6). Cosmetic only
 * (ADR-171 (3)): a hidden screen reached anyway is refused by the API and shown as a 403 state.
 */

export interface NavigationItem {
  readonly href: string;
  readonly label: string;
}

const ITEMS: readonly (NavigationItem & { readonly anyOf: readonly string[] })[] = [
  { href: "/queue", label: "Queue", anyOf: ["approver"] },
  { href: "/purchases", label: "Purchases", anyOf: ["approver", "tenant_admin"] },
  { href: "/agents", label: "Agents", anyOf: ["tenant_admin"] },
  { href: "/audit", label: "Audit", anyOf: ["approver", "tenant_admin"] },
];

export function navigationFor(roles: readonly string[]): NavigationItem[] {
  return ITEMS.filter((item) => item.anyOf.some((role) => roles.includes(role))).map(
    ({ href, label }) => ({ href, label }),
  );
}

/** Where to go after sign-in: the queue for approvers, else purchases; null for no known role. */
export function landingRouteFor(roles: readonly string[]): string | null {
  if (roles.includes("approver")) {
    return "/queue";
  }
  if (roles.includes("tenant_admin")) {
    return "/purchases";
  }
  return null;
}

const ROLE_LABELS: Readonly<Record<string, string>> = {
  approver: "approver",
  tenant_admin: "tenant admin",
};

/** Roles as text, e.g. "tenant admin, approver"; unknown roles shown as sent; "no role". */
export function rolesText(roles: readonly string[]): string {
  return roles.length === 0 ? "no role" : roles.map((role) => ROLE_LABELS[role] ?? role).join(", ");
}
