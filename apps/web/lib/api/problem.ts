/**
 * API errors as the console sees them. Every non-2xx answer from the API becomes an `ApiError`;
 * when the body is a well-formed `application/problem+json` envelope (API_SPEC §2.1) the parsed
 * problem is attached, so screens branch on `code` and never on `title` or `detail`
 * (docs/CONSOLE.md §5). A body that is not a valid problem leaves `problem` null and is treated
 * like a 500 by the screens.
 */

export interface ApiProblem {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code: string;
  readonly correlationId: string | null;
  /** Members beyond the RFC 9457 and AgentPay standard ones, e.g. `required_role`. */
  readonly extensions: Readonly<Record<string, unknown>>;
}

const STANDARD_MEMBERS = new Set(["type", "title", "status", "detail", "code", "correlation_id"]);

export class ApiError extends Error {
  readonly status: number;
  readonly problem: ApiProblem | null;
  /** Seconds from `Retry-After` when it is a non-negative integer, else null. */
  readonly retryAfterSeconds: number | null;

  constructor(status: number, problem: ApiProblem | null, retryAfterSeconds: number | null) {
    // The message names only the status and code: never a header or a request value.
    super(problem ? `API error ${status} ${problem.code}` : `API error ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.problem = problem;
    this.retryAfterSeconds = retryAfterSeconds;
  }

  get code(): string | null {
    return this.problem?.code ?? null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The problem in `body`, or null when it lacks a standard member or has one of the wrong type. */
export function parseProblem(body: unknown): ApiProblem | null {
  if (!isRecord(body)) {
    return null;
  }
  const { type, title, status, detail, code } = body;
  const correlationId = body["correlation_id"];
  if (
    typeof type !== "string" ||
    typeof title !== "string" ||
    typeof status !== "number" ||
    !Number.isInteger(status) ||
    typeof detail !== "string" ||
    typeof code !== "string" ||
    (correlationId !== undefined && typeof correlationId !== "string")
  ) {
    return null;
  }
  const extensions: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(body)) {
    if (!STANDARD_MEMBERS.has(key)) {
      extensions[key] = value;
    }
  }
  return {
    type,
    title,
    status,
    detail,
    code,
    correlationId: correlationId ?? null,
    extensions,
  };
}

function parseRetryAfter(header: string | null): number | null {
  if (header === null || !/^\d+$/.test(header.trim())) {
    return null;
  }
  return Number.parseInt(header.trim(), 10);
}

/** Builds the `ApiError` for a non-2xx response. Reads the body; call it once per response. */
export async function apiErrorFromResponse(response: Response): Promise<ApiError> {
  const contentType = response.headers.get("content-type") ?? "";
  let problem: ApiProblem | null = null;
  if (contentType.toLowerCase().startsWith("application/problem+json")) {
    try {
      problem = parseProblem(await response.json());
    } catch {
      problem = null;
    }
  }
  return new ApiError(
    response.status,
    problem,
    parseRetryAfter(response.headers.get("retry-after")),
  );
}
