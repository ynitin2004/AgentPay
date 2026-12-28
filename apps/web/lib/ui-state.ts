import { ApiError } from "./api/problem";

/**
 * Response → UI state (CONSOLE §5), shared by every screen. Branches on HTTP status and the
 * problem `code` only, never on `title` or `detail`. Screens add their own wording where §5 says
 * "screen-specific" (e.g. the 409 rows of §6.5) but start from this.
 */
export type UiStateKind =
  | "sign_in"
  | "agent_principal"
  | "no_access"
  | "not_found"
  | "conflict"
  | "invalid_cursor"
  | "validation"
  | "rate_limited"
  | "unavailable"
  | "failure";

export interface UiState {
  readonly kind: UiStateKind;
  /** The API's problem code, or null when the answer had none (network failure, bad body). */
  readonly code: string | null;
  readonly message: string;
  /** Shown with a copy button on every error state (CONSOLE §5). */
  readonly correlationId: string | null;
  readonly retryAfterSeconds: number | null;
  /** From `required_role` on `403 insufficient_role`. */
  readonly requiredRole: string | null;
  /** From `request_status` on `409 purchase_request_not_pending`. */
  readonly requestStatus: string | null;
}

const ROLE_NAMES: Readonly<Record<string, string>> = {
  approver: "approver",
  tenant_admin: "tenant admin",
};

function stringExtension(error: ApiError, name: string): string | null {
  const value = error.problem?.extensions[name];
  return typeof value === "string" ? value : null;
}

function state(
  kind: UiStateKind,
  message: string,
  error: ApiError | null,
  extra: Partial<Pick<UiState, "requiredRole" | "requestStatus">> = {},
): UiState {
  return {
    kind,
    code: error?.code ?? null,
    message,
    correlationId: error?.problem?.correlationId ?? null,
    retryAfterSeconds: error?.retryAfterSeconds ?? null,
    requiredRole: extra.requiredRole ?? null,
    requestStatus: extra.requestStatus ?? null,
  };
}

const SOMETHING_WENT_WRONG = "Something went wrong.";

/** The UI state for anything a call rejected with: an `ApiError`, a network error, a timeout. */
export function describeError(error: unknown): UiState {
  if (!(error instanceof ApiError) || error.problem === null) {
    return state("failure", SOMETHING_WENT_WRONG, error instanceof ApiError ? error : null);
  }
  const { status } = error;
  const code = error.code;
  if (status === 401) {
    return code === "credential_expired"
      ? state("sign_in", "Your session expired. Sign in again.", error)
      : state("sign_in", "Your session is not valid. Sign in again.", error);
  }
  if (status === 403 && code === "principal_type_not_allowed") {
    return state("agent_principal", "This console is for people, not agents.", error);
  }
  if (status === 403 && code === "insufficient_role") {
    const requiredRole = stringExtension(error, "required_role");
    const roleName = requiredRole === null ? null : (ROLE_NAMES[requiredRole] ?? requiredRole);
    const message =
      roleName === null
        ? "You do not have access to this page. Roles are granted by an administrator."
        : `This page needs the ${roleName} role in your organisation. Roles are granted by an administrator.`;
    return state("no_access", message, error, { requiredRole });
  }
  if (status === 404 && code === "not_found") {
    return state(
      "not_found",
      "Not found. It does not exist, or it is not in your organisation.",
      error,
    );
  }
  if (status === 409) {
    if (code === "purchase_request_not_pending") {
      const requestStatus = stringExtension(error, "request_status");
      const message =
        requestStatus === null
          ? "This request is no longer pending."
          : `This request is no longer pending. It is now ${requestStatus}.`;
      return state("conflict", message, error, { requestStatus });
    }
    if (code === "idempotency_key_conflict") {
      return state(
        "conflict",
        "This action conflicts with an earlier attempt. Reload and try again.",
        error,
      );
    }
    if (code === "idempotency_in_progress") {
      return state("conflict", "Still processing your earlier attempt.", error);
    }
    return state(
      "conflict",
      "This action is no longer possible in the request's current state.",
      error,
    );
  }
  if (status === 400 && code === "invalid_cursor") {
    return state("invalid_cursor", "The list changed; showing the first page.", error);
  }
  if (status === 422 && (code === "validation_error" || code === "forbidden_field")) {
    return state("validation", "Something went wrong with this request.", error);
  }
  if (status === 429 && code === "rate_limited") {
    const seconds = error.retryAfterSeconds;
    const message =
      seconds === null
        ? "Too many requests. Try again shortly."
        : `Too many requests. Try again in ${seconds} seconds.`;
    return state("rate_limited", message, error);
  }
  if (status === 503 && code === "rate_limit_unavailable") {
    return state(
      "unavailable",
      "Approvals are briefly unavailable. Try again shortly. You can still deny.",
      error,
    );
  }
  if (status === 503 && code === "purchase_request_busy") {
    return state("unavailable", "The request is busy. Retrying …", error);
  }
  if (status === 503 && code === "authentication_unavailable") {
    return state("unavailable", "Sign-in cannot be checked right now. Try again shortly.", error);
  }
  return state("failure", SOMETHING_WENT_WRONG, error);
}
