import { StatusBadge } from "@/components/purchase/display";

const LABELS: Readonly<Record<string, string>> = {
  ACTIVE: "Active",
  SUSPENDED: "Suspended",
  REVOKED: "Revoked",
  EXPIRED: "Expired",
};

/** An agent or credential status in words; a status this console does not know is shown as sent. */
export function statusLabel(status: string): string {
  return LABELS[status] ?? status;
}

/** An agent or credential status as a text badge (CONSOLE §6.7, §8: never colour alone). */
export function AgentStatusBadge({ status }: { readonly status: string }) {
  return <StatusBadge text={statusLabel(status)} />;
}
