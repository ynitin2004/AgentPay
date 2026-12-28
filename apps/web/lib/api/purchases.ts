import type { ApiClient } from "./client";
import type { components, operations } from "./schema";

/**
 * Purchase requests, the approval queue, approve and deny, and execution detail (API_SPEC §6.15,
 * §6.16, §16.1, §16.3, §16.4, §17.5) as the console calls them. Every request and response
 * type comes from the generated schema (`npm run api:types`).
 */

export type PurchaseRequest = components["schemas"]["PurchaseRequestResponse"];
export type PurchaseRequestList = components["schemas"]["PurchaseRequestListResponse"];
export type Approval = components["schemas"]["ApprovalResponse"];
export type Execution = components["schemas"]["ExecutionResponse"];

/** §16.1 query: `agent_id`, `limit`, `cursor` (§1.5). */
export type ApprovalQueueQuery = NonNullable<
  operations["list_approval_queue_v1_approvals_get"]["parameters"]["query"]
>;

/** §6.15 query. */
export type PurchaseListQuery = NonNullable<
  operations["list_purchase_requests_v1_purchase_requests_get"]["parameters"]["query"]
>;

export type PurchaseStatus = NonNullable<PurchaseListQuery["status"]>;
export type Decision = NonNullable<PurchaseListQuery["decision"]>;

/** API_SPEC §16.8 and §17.10 statuses, in lifecycle order for the filter. */
export const PURCHASE_STATUSES: readonly PurchaseStatus[] = [
  "PENDING_APPROVAL",
  "APPROVED",
  "AUTHORIZED",
  "EXECUTING",
  "SUCCEEDED",
  "FAILED",
  "DENIED",
  "EXPIRED",
  "CANCELLED",
];

/** Plan §5 decisions. */
export const DECISIONS: readonly Decision[] = ["AUTHORIZE", "REQUIRE_HUMAN_APPROVAL", "DENY"];

export type DecisionAction = "approve" | "deny";

/** Drops absent members so the query string carries only what was chosen. */
function definedOnly<T extends object>(query: T): T {
  return Object.fromEntries(
    Object.entries(query).filter(([, value]) => value !== undefined && value !== ""),
  ) as T;
}

/**
 * openapi-fetch resolves with `data` for every 2xx; the authorised fetch rejects with
 * `ApiError` for anything else, so a missing body here is an API answer the console cannot use.
 */
function required<T>(data: T | undefined): T {
  if (data === undefined) {
    throw new Error("the API answered without a body");
  }
  return data;
}

export async function listApprovalQueue(
  api: ApiClient,
  query: ApprovalQueueQuery,
): Promise<PurchaseRequestList> {
  const { data } = await api.GET("/v1/approvals", { params: { query: definedOnly(query) } });
  return required(data);
}

export async function listPurchaseRequests(
  api: ApiClient,
  query: PurchaseListQuery,
): Promise<PurchaseRequestList> {
  const { data } = await api.GET("/v1/purchase-requests", {
    params: { query: definedOnly(query) },
  });
  return required(data);
}

export async function getPurchaseRequest(
  api: ApiClient,
  requestId: string,
): Promise<PurchaseRequest> {
  const { data } = await api.GET("/v1/purchase-requests/{request_id}", {
    params: { path: { request_id: requestId } },
  });
  return required(data);
}

export async function getExecution(api: ApiClient, executionId: string): Promise<Execution> {
  const { data } = await api.GET("/v1/executions/{execution_id}", {
    params: { path: { execution_id: executionId } },
  });
  return required(data);
}

export interface DecisionCall {
  readonly requestId: string;
  readonly action: DecisionAction;
  /** Sent as typed; an empty note sends no body (an absent note, §16.3). */
  readonly note: string;
  readonly idempotencyKey: string;
}

/**
 * Approve or deny (§16.3, §16.4). The server decides the outcome; an approve's `200` may read
 * `DENIED`. A replayed `200` is the same answer as the first, so it is handled the same way
 * (the forwarder does not pass `Idempotency-Replayed` through, ADR-165 (1)).
 */
export async function decidePurchaseRequest(
  api: ApiClient,
  call: DecisionCall,
): Promise<PurchaseRequest> {
  const init = {
    params: {
      path: { request_id: call.requestId },
      header: { "Idempotency-Key": call.idempotencyKey },
    },
    ...(call.note === "" ? {} : { body: { note: call.note } }),
  };
  const { data } =
    call.action === "approve"
      ? await api.POST("/v1/purchase-requests/{request_id}/approve", init)
      : await api.POST("/v1/purchase-requests/{request_id}/deny", init);
  return required(data);
}
