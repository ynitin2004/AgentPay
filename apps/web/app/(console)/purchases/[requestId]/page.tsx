import type { Metadata } from "next";

import { PurchaseDetail } from "@/components/purchase/PurchaseDetail";

export const metadata: Metadata = { title: "Purchase detail" };

/**
 * Purchase detail with evidence, approve and deny (CONSOLE §6.4, §6.5). The path value is passed
 * to the API as is; a value that names nothing in the caller's tenant gets the API's `404`.
 */
export default async function PurchaseDetailPage({
  params,
}: {
  readonly params: Promise<{ readonly requestId: string }>;
}) {
  const { requestId } = await params;
  return <PurchaseDetail requestId={requestId} />;
}
