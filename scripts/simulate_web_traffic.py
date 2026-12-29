"""Pretend to be the website sensor: send normal visits plus one scanner burst to YOUR OWN
SentinelAI ingest endpoint. Use it to test the pipeline before connecting a real site.

    python -m scripts.simulate_web_traffic                       # local stack
    python -m scripts.simulate_web_traffic --url https://your-sentinel-domain --token <INGEST_TOKEN>

Nothing here touches any website: it only POSTs JSON descriptions of requests to SentinelAI.
The attacker IP is from a documentation range (RFC 5737) and is in the synthetic threat feed.
"""

import argparse
import random

import httpx

from core.config import get_settings

SITE = "demo-site.example"
PAGES = ["/", "/menu", "/gallery", "/about", "/order", "/contact"]
VISITORS = [("100.64.10.20", "IN"), ("100.64.11.21", "IN"), ("100.64.12.22", "SG")]
ATTACKER = ("203.0.113.99", "NL")
PROBES = [
    ("/search", "q=' OR 1=1--"),
    ("/search", "id=1 UNION SELECT username,password FROM users"),
    ("/.env", ""),
    ("/wp-login.php", ""),
    ("/search", "q=<script>alert(1)</script>"),
    ("/../../etc/passwd", ""),
]
BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15"


def send(client: httpx.Client, ip: str, country: str, path: str, query: str = "", ua: str = BROWSER) -> dict:
    r = client.post(
        "/api/ingest/web",
        json={
            "site": SITE,
            "method": "GET",
            "path": path,
            "query": query,
            "ip": ip,
            "country": country,
            "user_agent": ua,
        },
    )
    r.raise_for_status()
    return r.json()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--token", default=get_settings().ingest_token)
    a = ap.parse_args()
    # reproducible fake traffic, not a security use of randomness
    rng = random.Random(1)  # nosec B311
    with httpx.Client(base_url=a.url, headers={"X-Ingest-Token": a.token}, timeout=10) as c:
        for _ in range(30):  # normal visitors browsing
            ip, cc = rng.choice(VISITORS)
            send(c, ip, cc, rng.choice(PAGES))
        print("sent 30 normal visits (no alerts expected)")
        for i in range(64):  # scanner crawling every page fast -> request_burst
            send(c, *ATTACKER, PAGES[i % len(PAGES)], ua="Mozilla/5.0 (compatible; scanner)")
        alert = None
        for path, query in PROBES:  # then the attack probes -> web_attack_signature
            res = send(c, *ATTACKER, path, query, ua="sqlmap/1.8#stable")
            alert = res.get("alert_id") or alert
            print(
                f"  {path}{'?' + query if query else ''}"[:70].ljust(72),
                "->",
                ", ".join(res["detections"]) or "normal",
            )
        print(f"\nOne investigation opened: {alert}\nOpen the console -> Needs decision.")


if __name__ == "__main__":
    main()
