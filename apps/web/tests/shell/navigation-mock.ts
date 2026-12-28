import { vi } from "vitest";

/** The App Router hooks the shell uses, for rendering outside Next.js. */
export const router = { push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() };

vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/",
}));
