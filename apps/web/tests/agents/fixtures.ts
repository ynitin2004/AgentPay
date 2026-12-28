/** Synthetic agents and policy versions in the API_SPEC §6.7 and §6.11 wire shapes. */
export const AGENT_ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";
export const AUTHOR_ID = "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48";

export function agent(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    agent_id: AGENT_ID,
    tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
    name: "laptop-buyer",
    status: "ACTIVE",
    created_at: "2026-12-17T09:31:00.000000Z",
    updated_at: "2026-12-17T09:31:00.000000Z",
    revoked_at: null,
    credential: {
      credential_id: "c7a91e02-4b6d-4e3f-9a58-1d2c3b4a5e6f",
      status: "ACTIVE",
      scopes: ["purchase:create", "purchase:read"],
      created_at: "2026-12-17T09:31:00.000000Z",
      expires_at: "2027-03-17T09:31:00.000000Z",
      last_used_at: null,
    },
    ...overrides,
  };
}

export function policyVersion(version: number, overrides: Record<string, unknown> = {}) {
  return {
    policy_id: "0f3a6c2e-7b1d-4e59-8a24-6c0d9e1b2f37",
    policy_version_id: `5e2b9d14-0c7a-4f38-b6e1-${version.toString(16).padStart(12, "0")}`,
    agent_id: AGENT_ID,
    version,
    limits: [
      {
        currency: "INR",
        per_transaction_max_minor: 8000000,
        daily_limit_minor: 15000000,
        approval_threshold_minor: 2500000,
      },
    ],
    allowed_merchants: ["merchant-amazon-demo", "merchant-flipkart-demo"],
    blocked_merchants: [],
    valid_until: null,
    effective_at: `2026-12-${String(10 + version).padStart(2, "0")}T10:00:00.000000Z`,
    is_expired: false,
    created_by: { actor_type: "human", actor_id: AUTHOR_ID },
    created_at: "2026-12-18T10:00:00.000000Z",
    ...overrides,
  };
}
