# Website sensors

Drop-in files that report page requests from a website to SentinelAI (`POST /api/ingest/web`).

| Host | File to copy into your website repo |
|---|---|
| Vercel | `vercel/middleware.ts` → project root, plus `npm install @vercel/functions` |
| Netlify | `netlify/netlify/edge-functions/sentinel.ts` → `netlify/edge-functions/sentinel.ts` |

Both need two environment variables on the host: `SENTINEL_URL` and `SENTINEL_INGEST_TOKEN`.
Full guide, architecture and compatibility: [`docs/website-connector.md`](../docs/website-connector.md).
