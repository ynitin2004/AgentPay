import type { Metadata } from "next";
import { Suspense } from "react";

import { PurchaseList } from "@/components/purchase/PurchaseList";

export const metadata: Metadata = { title: "Purchases" };

/** Purchases list (CONSOLE §6.3). */
export default function PurchasesPage() {
  return (
    <Suspense fallback={<p aria-busy="true">Loading …</p>}>
      <PurchaseList />
    </Suspense>
  );
}
