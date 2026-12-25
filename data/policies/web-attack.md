---
title: Website Attack Response Procedure
version: 1.0
---
## 1. Scope
Covers attacks seen by the website sensor on sites hosted on managed platforms such as Vercel or Netlify: injection probes (SQL injection, cross-site scripting, path traversal), probes for sensitive files such as /.env or /.git, and automated scanners.

## 2. Triage
A single matching request is common background noise on the internet and is usually an automated scanner. Treat it as an incident when the same IP sends several matching requests, sends a burst of traffic, or appears in threat intelligence. Static sites cannot run SQL, so an injection probe against a static page is low impact unless it reaches an API or backend endpoint.

## 3. Containment (requires analyst approval)
Block the source IP or its network in the hosting provider's firewall (Vercel Firewall or Netlify traffic rules) for a limited time, normally 24 hours. Never block shared ranges such as a campus or office network without checking who uses them.

## 4. Hardening
Check every endpoint the probe targeted, especially form handlers and backend scripts. Secrets, API keys and admin PIN codes must never be shipped in client-side JavaScript, because anyone can read them in the browser. Move such checks to a server-side function.

## 5. Privacy
Request logs contain IP addresses, which are personal data under privacy law such as India's DPDP Act 2023. Keep them only as long as the investigation needs, and mention the monitoring in the site's privacy notice.
