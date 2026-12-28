import type { Metadata } from "next";

import { AuditTimelineView } from "@/components/audit/AuditTimelineView";
import { auditFiltersFromSearchParams } from "@/components/audit/filters";

export const metadata: Metadata = { title: "Audit timeline" };

/** Audit timeline (CONSOLE §6.8); the filters are the URL's query (API_SPEC §19.2 names). */
export default async function AuditPage({
  searchParams,
}: {
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  return <AuditTimelineView filters={auditFiltersFromSearchParams(await searchParams)} />;
}
