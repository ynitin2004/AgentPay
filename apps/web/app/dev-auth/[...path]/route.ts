import { handleDevAuth } from "@/lib/server/dev-auth";

// Local-only path to the dev token service (ADR-165 (2)). Decided per request, never prerendered.
export const dynamic = "force-dynamic";

interface Context {
  readonly params: Promise<{ path: string[] }>;
}

async function handle(request: Request, context: Context): Promise<Response> {
  const { path } = await context.params;
  return handleDevAuth(request, path);
}

export { handle as DELETE, handle as GET, handle as PATCH, handle as POST, handle as PUT };
