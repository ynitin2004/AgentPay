/** Synthetic audit rows in the API_SPEC §19.3 wire shape. */
export const REQUEST_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";
export const AGENT_ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";
export const HUMAN_ID = "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48";

let counter = 0;

export function auditRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  counter += 1;
  const suffix = counter.toString(16).padStart(12, "0");
  return {
    audit_event_id: `01941302-1a7c-7d10-b3e4-${suffix}`,
    occurred_at: "2026-12-18T10:20:00.004512Z",
    actor: { actor_type: "human", actor_id: HUMAN_ID },
    action: "approval.approved",
    resource_type: "purchase_request",
    resource_id: REQUEST_ID,
    correlation_id: `b2f0c1d4-7e3a-4c95-8a61-${suffix}`,
    metadata: { action: "APPROVE", outcome: "APPROVED" },
    ...overrides,
  };
}

export function page(rows: unknown[], nextCursor: string | null = null): Record<string, unknown> {
  return { data: rows, next_cursor: nextCursor };
}
