/**
 * SentinelAI website sensor for sites hosted on NETLIFY (React/Vite, plain HTML, ...).
 *
 * Copy this file to  netlify/edge-functions/sentinel.ts  in your website project. No package install
 * needed. Then: Netlify dashboard -> Site configuration -> Environment variables:
 *     SENTINEL_URL           = https://your-sentinel-domain     (no trailing slash)
 *     SENTINEL_INGEST_TOKEN  = the INGEST_TOKEN from SentinelAI's .env
 *
 * How it works, per page request:
 *   1. Netlify runs this edge function before serving the page.
 *   2. We copy a few facts about the request (IP, path, query, browser, country).
 *   3. context.waitUntil() sends them to SentinelAI in the background, so the visitor
 *      never waits and the site keeps working if SentinelAI is down.
 *   4. Returning nothing tells Netlify to continue to your site unchanged.
 */
import type { Config, Context } from "@netlify/edge-functions";

export default async (request: Request, context: Context) => {
  const sentinel = Netlify.env.get("SENTINEL_URL");
  const token = Netlify.env.get("SENTINEL_INGEST_TOKEN");
  if (!sentinel || !token) return;

  const url = new URL(request.url);
  const report = {
    site: url.host,
    method: request.method,
    path: url.pathname.slice(0, 2048),
    query: url.search.slice(1, 2049),
    ip: context.ip,
    country: context.geo?.country?.code ?? null,
    user_agent: (request.headers.get("user-agent") ?? "").slice(0, 400),
  };
  context.waitUntil(
    fetch(`${sentinel}/api/ingest/web`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Ingest-Token": token },
      body: JSON.stringify(report),
    }).catch(() => undefined),
  );
};

// Run on every path except static files.
export const config: Config = {
  path: "/*",
  excludedPath: ["/assets/*", "/*.png", "/*.jpg", "/*.jpeg", "/*.svg", "/*.webp", "/*.ico", "/*.css", "/*.js", "/*.woff2"],
};
