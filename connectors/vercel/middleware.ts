/**
 * SentinelAI website sensor for sites hosted on VERCEL (React/Vite, plain HTML, Next.js 15 and earlier).
 *
 * Copy this file to the ROOT of your website project (next to package.json), then:
 *   npm install @vercel/functions
 *   Vercel dashboard -> Project -> Settings -> Environment Variables:
 *     SENTINEL_URL           = https://your-sentinel-domain     (no trailing slash)
 *     SENTINEL_INGEST_TOKEN  = the INGEST_TOKEN from SentinelAI's .env
 *
 * How it works, per page request:
 *   1. Vercel runs this function BEFORE serving the page.
 *   2. We copy a few facts about the request (IP, path, query, browser, country).
 *   3. waitUntil() sends them to SentinelAI in the background, AFTER the visitor already
 *      has the page, so the site never gets slower and never breaks if SentinelAI is down.
 *   4. next() lets the request continue to your site unchanged. Nothing is blocked here.
 */
import { geolocation, ipAddress, next } from "@vercel/functions";

// Skip static files (images, scripts, fonts): attacks target pages and APIs, and this keeps
// the number of middleware runs (part of your Vercel plan's usage) low.
export const config = {
  matcher: ["/((?!assets/|_next/static|.*\\.(?:png|jpe?g|gif|svg|webp|ico|css|js|map|woff2?|ttf)$).*)"],
};

export default function middleware(request: Request, context: { waitUntil(p: Promise<unknown>): void }) {
  const url = new URL(request.url);
  const sentinel = process.env.SENTINEL_URL;
  const token = process.env.SENTINEL_INGEST_TOKEN;

  if (sentinel && token) {
    const report = {
      site: url.host,
      method: request.method,
      path: url.pathname.slice(0, 2048),
      query: url.search.slice(1, 2049),
      ip: ipAddress(request) ?? "0.0.0.0",
      country: geolocation(request).country ?? null,
      user_agent: (request.headers.get("user-agent") ?? "").slice(0, 400),
    };
    context.waitUntil(
      fetch(`${sentinel}/api/ingest/web`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Ingest-Token": token },
        body: JSON.stringify(report),
      }).catch(() => undefined), // SentinelAI down? The website must not care.
    );
  }
  return next();
}
