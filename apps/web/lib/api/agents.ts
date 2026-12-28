import type { ApiClient } from "./client";
import { MalformedResponseError } from "./humans-me";
import type { components, operations } from "./schema";

/**
 * Agent and policy reads for the console (API_SPEC §6.5, §6.7, §6.12, §6.13; CONSOLE §6.6, §6.7),
 * through the session's typed client with the generated parameter and response types. Bodies are
 * still checked at run time for the fields a screen branches on.
 */
export type Agent = components["schemas"]["AgentResponse"];
export type AgentCredential = components["schemas"]["CredentialResponse"];
export type PolicyVersion = components["schemas"]["PolicyVersionResponse"];
export type PolicyLimit = components["schemas"]["PolicyLimitResponse"];

export type AgentListQuery = NonNullable<
  operations["list_agents_v1_agents_get"]["parameters"]["query"]
>;
export type CursorQuery = NonNullable<
  operations["list_policy_versions_v1_agents__agent_id__policies_versions_get"]["parameters"]["query"]
>;
export type AgentStatus = NonNullable<AgentListQuery["status"]>;

/** §6.5 `status` filter values, in the generated type's order. */
export const AGENT_STATUSES: readonly AgentStatus[] = ["ACTIVE", "SUSPENDED", "REVOKED"];

export interface CursorPage<T> {
  readonly data: readonly T[];
  readonly nextCursor: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The §1.5 envelope with each item checked by `isItem`. Only the fields a screen branches on are
 * checked; the rest are displayed as text, so a wrong type there cannot change what is shown.
 */
function parsePage<T>(body: unknown, isItem: (value: unknown) => value is T): CursorPage<T> {
  if (!isRecord(body) || !Array.isArray(body["data"])) {
    throw new MalformedResponseError();
  }
  const cursor = body["next_cursor"];
  if (cursor !== null && typeof cursor !== "string") {
    throw new MalformedResponseError();
  }
  const data: unknown[] = body["data"];
  if (!data.every(isItem)) {
    throw new MalformedResponseError();
  }
  return { data, nextCursor: cursor };
}

function isAgent(value: unknown): value is Agent {
  return (
    isRecord(value) &&
    typeof value["agent_id"] === "string" &&
    typeof value["name"] === "string" &&
    typeof value["status"] === "string" &&
    isRecord(value["credential"]) &&
    Array.isArray(value["credential"]["scopes"])
  );
}

function isPolicyVersion(value: unknown): value is PolicyVersion {
  return (
    isRecord(value) &&
    typeof value["policy_version_id"] === "string" &&
    Number.isInteger(value["version"]) &&
    Array.isArray(value["limits"]) &&
    value["limits"].every(
      (limit) =>
        isRecord(limit) &&
        typeof limit["currency"] === "string" &&
        Number.isSafeInteger(limit["per_transaction_max_minor"]) &&
        Number.isSafeInteger(limit["daily_limit_minor"]) &&
        Number.isSafeInteger(limit["approval_threshold_minor"]),
    ) &&
    Array.isArray(value["allowed_merchants"]) &&
    Array.isArray(value["blocked_merchants"]) &&
    typeof value["is_expired"] === "boolean" &&
    isRecord(value["created_by"]) &&
    typeof value["created_by"]["actor_id"] === "string"
  );
}

export async function listAgents(
  api: ApiClient,
  query: AgentListQuery = {},
): Promise<CursorPage<Agent>> {
  const { data } = await api.GET("/v1/agents", { params: { query } });
  return parsePage(data, isAgent);
}

export async function getAgent(api: ApiClient, agentId: string): Promise<Agent> {
  const { data } = await api.GET("/v1/agents/{agent_id}", {
    params: { path: { agent_id: agentId } },
  });
  if (!isAgent(data)) {
    throw new MalformedResponseError();
  }
  return data;
}

export async function getCurrentPolicy(api: ApiClient, agentId: string): Promise<PolicyVersion> {
  const { data } = await api.GET("/v1/agents/{agent_id}/policies/current", {
    params: { path: { agent_id: agentId } },
  });
  if (!isPolicyVersion(data)) {
    throw new MalformedResponseError();
  }
  return data;
}

export async function listPolicyVersions(
  api: ApiClient,
  agentId: string,
  query: CursorQuery = {},
): Promise<CursorPage<PolicyVersion>> {
  const { data } = await api.GET("/v1/agents/{agent_id}/policies/versions", {
    params: { path: { agent_id: agentId }, query },
  });
  return parsePage(data, isPolicyVersion);
}
