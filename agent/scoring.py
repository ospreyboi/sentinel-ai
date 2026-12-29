"""Deterministic, documented risk scoring. The LLM explains this result; it never sets it.

| Indicator                  | Points | Rule                                                          |
|----------------------------|--------|---------------------------------------------------------------|
| multiple_failed_logins     | +15    | >=5 failures for the user, or from the source IP, in window   |
| success_after_failures     | +20    | a success preceded by >=5 failures for that user in 30 min    |
| unusual_location           | +15    | successful login from a location absent from the baseline     |
| suspicious_ip_reputation   | +25    | source or destination IP rated suspicious/malicious           |
| new_device                 | +10    | successful login from a device absent from the baseline       |
| related_endpoint_alert     | +15    | an EDR alert for the user/endpoint in the window              |
| password_spray_source      | +15    | the source IP failed against >=3 distinct users               |
| web_attack_signature       | +30    | website sensor: a request from the IP matched an attack rule  |
| request_burst              | +15    | >=60 website requests from the IP within 5 minutes            |

Severity bands (project-defined, calibrate with evaluation/): Low 0-29, Medium 30-49,
High 50-74, Critical 75-100.
Confidence = min(0.95, 0.2 + 0.1 * independent_sources + 0.1 * min(indicators, 4)).
"""

from dataclasses import dataclass, field
from datetime import timedelta

from core.analytics import parse_ts

POINTS = {
    "multiple_failed_logins": 15,
    "success_after_failures": 20,
    "unusual_location": 15,
    "suspicious_ip_reputation": 25,
    "new_device": 10,
    "related_endpoint_alert": 15,
    # a risk weight, not a credential (bandit B105 false positive)
    "password_spray_source": 15,  # nosec B105
    "web_attack_signature": 30,
    "request_burst": 15,
}
FAILURE_THRESHOLD = 5
SPRAY_USER_THRESHOLD = 3
WEB_BURST_THRESHOLD = 60  # keep in sync with Settings.web_burst_threshold
WEB_BURST_WINDOW = timedelta(minutes=5)
BAD_REPUTATIONS = {"suspicious", "malicious"}


def severity_for(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


@dataclass
class RiskResult:
    score: int
    severity: str
    confidence: float
    category: str
    breakdown: list[dict] = field(default_factory=list)
    sources_available: list[str] = field(default_factory=list)


def all_events(evidence: dict) -> list[dict]:
    seen, out = set(), []
    for key in ("user_events", "ip_events", "endpoint_events"):
        for e in evidence.get(key) or []:
            if e["event_id"] not in seen:
                seen.add(e["event_id"])
                out.append(e)
    return sorted(out, key=lambda e: e["timestamp"])


def assess(alert: dict, evidence: dict, initial_category: str) -> RiskResult:
    events = all_events(evidence)
    user_id, src_ip = alert.get("user_id"), alert.get("source_ip")
    profile = evidence.get("user_profile") or {}
    baseline_ok = bool(profile.get("has_baseline"))
    hits: list[dict] = []

    def hit(name: str, why: str, ids: list[str]) -> None:
        hits.append(
            {
                "indicator": name,
                "points": POINTS[name],
                "reason": why,
                "event_ids": list(dict.fromkeys(ids))[:20],
            }
        )

    fails_user = [
        e for e in events if e["event_type"] == "login_failure" and user_id and e.get("user_id") == user_id
    ]
    fails_ip = [
        e for e in events if e["event_type"] == "login_failure" and src_ip and e.get("source_ip") == src_ip
    ]
    successes = [
        e
        for e in events
        if e["event_type"] == "login_success"
        and ((user_id and e.get("user_id") == user_id) or (src_ip and e.get("source_ip") == src_ip))
    ]

    worst = max((fails_user, fails_ip), key=len)
    if len(worst) >= FAILURE_THRESHOLD:
        hit(
            "multiple_failed_logins",
            f"{len(worst)} failed logins in the window",
            [e["event_id"] for e in worst],
        )

    for s in successes:
        t = parse_ts(s["timestamp"])
        prior = [
            f
            for f in events
            if f["event_type"] == "login_failure"
            and f.get("user_id") == s.get("user_id")
            and t - timedelta(minutes=30) <= parse_ts(f["timestamp"]) < t
        ]
        if len(prior) >= FAILURE_THRESHOLD:
            hit(
                "success_after_failures",
                f"successful login after {len(prior)} failures within 30 minutes",
                [f["event_id"] for f in prior] + [s["event_id"]],
            )
            break

    if baseline_ok:
        known_loc, known_dev = set(profile["known_locations"]), set(profile["known_devices"])
        odd_loc = [s for s in successes if s.get("location") and s["location"] not in known_loc]
        if odd_loc:
            hit(
                "unusual_location",
                f"login from {sorted({s['location'] for s in odd_loc})} not in baseline {sorted(known_loc)}",
                [s["event_id"] for s in odd_loc],
            )
        odd_dev = [s for s in successes if s.get("device") and s["device"] not in known_dev]
        if odd_dev:
            hit(
                "new_device",
                f"login from unseen device(s) {sorted({s['device'] for s in odd_dev})}",
                [s["event_id"] for s in odd_dev],
            )

    reps = evidence.get("ip_reputation") or {}
    bad = {ip: r for ip, r in reps.items() if r.get("reputation") in BAD_REPUTATIONS}
    if bad:
        ids = [e["event_id"] for e in events if e.get("source_ip") in bad or e.get("dest_ip") in bad]
        hit(
            "suspicious_ip_reputation",
            "threat-intel match: " + ", ".join(f"{ip} ({r['reputation']})" for ip, r in bad.items()),
            ids,
        )

    edr = [e for e in events if e["event_type"] == "endpoint_alert"]
    if edr:
        hit(
            "related_endpoint_alert",
            f"{len(edr)} endpoint alert(s) for the same user/host",
            [e["event_id"] for e in edr],
        )

    if src_ip:
        targeted = {e.get("user_id") for e in fails_ip if e.get("user_id")}
        if len(targeted) >= SPRAY_USER_THRESHOLD:
            hit(
                "password_spray_source",
                f"{src_ip} failed against {len(targeted)} accounts",
                [e["event_id"] for e in fails_ip],
            )

    # --- website sensor (source == "web") ---------------------------------------------
    web = [e for e in events if e.get("source") == "web" and src_ip and e.get("source_ip") == src_ip]
    attacks = [e for e in web if e["event_type"] == "web_attack"]
    if attacks:
        rules = sorted({r for e in attacks for r in (e.get("status") or "").split(",") if r})
        hit(
            "web_attack_signature",
            f"{len(attacks)} request(s) matched attack rules: {', '.join(rules)}",
            [e["event_id"] for e in attacks],
        )
    if web and alert.get("timestamp"):
        t_alert = parse_ts(alert["timestamp"])
        recent = [e for e in web if t_alert - WEB_BURST_WINDOW <= parse_ts(e["timestamp"]) <= t_alert]
        if len(recent) >= WEB_BURST_THRESHOLD:
            hit(
                "request_burst",
                f"{len(recent)} website requests from {src_ip} in 5 minutes",
                [e["event_id"] for e in recent],
            )

    sources = []
    if [e for e in events if e.get("source") != "web"]:
        sources.append("authentication_logs")
    if web:
        sources.append("web_logs")
    if baseline_ok:
        sources.append("user_baseline")
    if any(r.get("reputation") not in (None, "unknown") for r in reps.values()):
        sources.append("threat_intelligence")
    if evidence.get("endpoint") or evidence.get("endpoint_events"):
        sources.append("endpoint_records")

    score = min(100, sum(h["points"] for h in hits))
    confidence = round(min(0.95, 0.2 + 0.1 * len(sources) + 0.1 * min(len(hits), 4)), 2)
    return RiskResult(
        score=score,
        severity=severity_for(score),
        confidence=confidence,
        category=refine_category(initial_category, {h["indicator"] for h in hits}),
        breakdown=hits,
        sources_available=sources,
    )


def refine_category(initial: str, indicators: set[str]) -> str:
    if initial in {"endpoint_threat", "network_anomaly", "web_attack"}:
        return initial
    if "success_after_failures" in indicators:
        return "account_compromise"
    if indicators & {"multiple_failed_logins", "password_spray_source"}:
        return "brute_force"
    return "suspicious_login"


ALERT_TYPE_CATEGORY = {
    "suspicious_login": "suspicious_login",
    "unusual_location": "suspicious_login",
    "multiple_failed_logins": "brute_force",
    "endpoint_alert": "endpoint_threat",
    "network_anomaly": "network_anomaly",
    "web_attack": "web_attack",
}


def classify_alert(alert: dict) -> tuple[str, str]:
    """(category, initial severity estimate) from the alert alone, before any evidence."""
    category = ALERT_TYPE_CATEGORY.get(alert.get("alert_type", ""), "unknown")
    initial = "medium" if category in {"endpoint_threat", "brute_force", "web_attack"} else "low"
    return category, initial
