import { apiBaseUrl } from "@/lib/server/config";
import { apiTarget, forward } from "@/lib/server/forward";

// Forwards every /v1 call to the API unchanged (docs/CONSOLE.md §4.4). Never cached, never
// prerendered.
export const dynamic = "force-dynamic";

function handle(request: Request): Promise<Response> {
  return forward(request, apiTarget(request, apiBaseUrl()));
}

export { handle as DELETE, handle as GET, handle as PATCH, handle as POST, handle as PUT };
