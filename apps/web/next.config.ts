import type { NextConfig } from "next";

/**
 * Content-Security-Policy for every console page (ADR-165 (3)). `connect-src 'self'` is the
 * point: page scripts can send the in-memory token only to the console's own origin. Next.js
 * inlines its bootstrap scripts, hence `'unsafe-inline'` for scripts and styles; `next dev`
 * additionally needs `'unsafe-eval'`, which a production build never gets.
 */
function contentSecurityPolicy(): string {
  const scriptSource =
    process.env.NODE_ENV === "development"
      ? "'self' 'unsafe-inline' 'unsafe-eval'"
      : "'self' 'unsafe-inline'";
  return [
    "default-src 'self'",
    `script-src ${scriptSource}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Content-Security-Policy", value: contentSecurityPolicy() },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "no-referrer" },
        ],
      },
    ];
  },
};

export default nextConfig;
