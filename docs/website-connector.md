# Website sensor: connecting a real website to SentinelAI

## Terms

| Term | Meaning here |
|---|---|
| Website sensor | One small file added to your website project (`connectors/`). It reports each page request to SentinelAI |
| Middleware / edge function | Code your host (Vercel or Netlify) runs **before** serving a page. It sees the request, then lets it through |
| `waitUntil()` | Lets the sensor send its report **after** the visitor already has the page, so the site is never slowed down |
| Ingest endpoint | `POST /api/ingest/web` on SentinelAI: receives reports, runs detection rules, stores events |
| Ingest token | A shared secret. The sensor sends it in the `X-Ingest-Token` header, and SentinelAI rejects anything without it |
| Detection rule | A readable pattern for a known attack (SQL injection, XSS, path traversal, sensitive-file probe, scanner tool) |
| Bucket | A 10-minute window per IP. All attacks from one IP in one bucket become **one** alert |
| Settle delay | SentinelAI waits 20 s after the first probe before investigating, so it sees the whole burst |

## How it works

```mermaid
sequenceDiagram
  participant V as Visitor or attacker
  participant H as Your site on Vercel/Netlify
  participant S as SentinelAI /api/ingest/web
  participant A as LangGraph agent
  participant P as SOC analyst
  V->>H: GET /search?q=' OR 1=1--
  H-->>V: page served immediately (nothing blocked)
  H--)S: waitUntil: {ip, path, query, user agent, country} + token
  S->>S: check token, rate limit, validate, run detection rules
  S->>S: store event (http_request or web_attack)
  S->>A: rule fired: one alert per IP per 10 min, start after 20 s
  A->>A: MCP evidence, score, policy (RAG), report, draft incident
  A->>P: pause: approve or reject in the console
```

| Step | File | What to read |
|---|---|---|
| 1. Sensor on your site | `connectors/vercel/middleware.ts` or `connectors/netlify/netlify/edge-functions/sentinel.ts` | ~40 lines, commented line by line |
| 2. Receive and check | `backend/api/ingest.py` | Token check, rate limit, storing the event, alert bucketing, settle delay |
| 3. Detect | `ingestion/web.py` | The rule table at the top; `detect()` is a pure function |
| 4. Score | `agent/scoring.py` | `web_attack_signature` (+30), `request_burst` (+15), plus the existing threat-intel check (+25) |
| 5. Advise | `data/policies/web-attack.md` | Found by RAG and cited in the report |
| 6. Show | `frontend/src/components/Timeline.tsx` | "Web traffic" lane: red diamonds are attacks, grey dots are normal requests |

**Example scores**

| What happened | Indicators | Score | Severity |
|---|---|---|---|
| One SQL-injection probe from an unknown IP | signature 30 | 30 | Medium → analyst reviews |
| A scanner bursts 70 requests including 6 probes, from a known-bad IP | signature 30 + burst 15 + threat intel 25 | 70 | High |
| Normal visitors | none | no alert | — |

## Compatibility

| Host / setup | Works? | Notes |
|---|---|---|
| Vercel: React + Vite, plain HTML, Create React App, Next.js 15 and earlier | Yes | `middleware.ts` at the project root, plus `npm install @vercel/functions` |
| Vercel: Next.js 16+ | Yes, renamed | Next.js 16 calls this file `proxy.ts`; same code, export `proxy` |
| Netlify: any framework | Yes | `netlify/edge-functions/sentinel.ts`; no package to install |
| GitHub Pages | No | GitHub Pages runs no server code and gives no request logs. Move the site to Vercel or Netlify (both import a GitHub repo in a few clicks) |
| Google Apps Script backends | Partly | The sensor sees requests to your site's pages, not calls the browser makes directly to `script.google.com` |
| Your own server with Nginx | Use AlertSense | It reads Nginx log files directly |

**Costs:** the sensor runs on every page request (not on images, CSS or JS), which counts toward your host's free middleware/edge usage. A small family or portfolio site stays far below those limits.

## Setup

**A. SentinelAI side**
1. Deploy SentinelAI with HTTPS (README → Deployment), e.g. `https://203-0-113-10.sslip.io`.
2. Generate the token: `openssl rand -hex 32`, put it in the server's `.env` as `INGEST_TOKEN=…`, then restart: `dc up -d`.
3. Test from your laptop:
   ```bash
   curl -s -X POST https://YOUR_SENTINEL/api/ingest/web \
     -H "X-Ingest-Token: YOUR_TOKEN" -H "Content-Type: application/json" \
     -d '{"site":"test","path":"/","ip":"100.64.1.1"}'
   ```
   Expect `{"stored":"WEB-…","detections":[]}`.

**B. Website side (Vercel)**
1. Copy `connectors/vercel/middleware.ts` to the root of your website repo.
2. `npm install @vercel/functions`
3. Vercel → Project → Settings → Environment Variables: `SENTINEL_URL` and `SENTINEL_INGEST_TOKEN`.
4. Commit and push; Vercel redeploys.

**B. Website side (Netlify)**
1. Copy `connectors/netlify/netlify/edge-functions/sentinel.ts` into `netlify/edge-functions/` in your website repo.
2. Netlify → Site configuration → Environment variables: `SENTINEL_URL` and `SENTINEL_INGEST_TOKEN`.
3. Commit and push; Netlify redeploys.

**C. Check it end to end** (on **your own** site only)
1. Open a few pages of your site normally. `curl -H "X-Ingest-Token: YOUR_TOKEN" https://YOUR_SENTINEL/api/ingest/web/stats` should show `http_request` counts going up.
2. Visit `https://YOUR_SITE/?q=%27%20OR%201%3D1--` in the browser. About 20 seconds later a **Web attack** investigation appears under **Needs decision**.

**Without a website:** `python -m scripts.simulate_web_traffic` (or `make simulate-web`) sends 30 normal visits and a scanner burst to your local SentinelAI.

## Limits (say these in interviews)

| Limit | Why it is acceptable here |
|---|---|
| Detects and investigates; does **not** block | Blocking is a human decision (approval). The analyst blocks the IP in the Vercel/Netlify firewall |
| Signature rules catch noisy, known attacks | Skilled attackers avoid signatures. The rules are a transparent baseline you can test and extend |
| The ingest endpoint is public | Protected by the token, a rate limit, strict input validation, and IP-address validation |
| IP addresses are personal data | Mention monitoring in the site's privacy notice and keep logs only as long as needed (DPDP Act 2023) |

## Troubleshooting

| Symptom | Check |
|---|---|
| `stats` shows nothing | Environment variables set on the **host** (not in code)? Redeployed after setting them? |
| 401 from the endpoint | The token on the host must equal `INGEST_TOKEN` on the server exactly |
| Requests arrive but no alert | Normal traffic never alerts. Use the test URL in step C.2 |
| Alert appears but shows few events | Wait for the settle delay (`WEB_SETTLE_S`, default 20 s) |
