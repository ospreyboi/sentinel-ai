"""Pure functions over event dicts. Shared by the MCP server (real DB) and the
in-memory tool double used in tests/evaluation, so both behave identically."""

import ipaddress
from datetime import UTC, datetime, timedelta


def parse_ts(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def build_user_profile(user: dict | None, events: list[dict], as_of: datetime, days: int = 14) -> dict:
    """Behavioural baseline from history that ends 24h before `as_of`
    (so the activity being investigated never pollutes its own baseline)."""
    start, end = as_of - timedelta(days=days), as_of - timedelta(hours=24)
    hist = [e for e in events if start <= parse_ts(e["timestamp"]) < end]
    ok = [e for e in hist if e["event_type"] == "login_success"]
    return {
        "user": user,  # minimised record: no email/PII beyond what investigation needs
        "baseline_window": {"start": start.isoformat(), "end": end.isoformat()},
        "successful_logins": len(ok),
        "failed_logins": sum(e["event_type"] == "login_failure" for e in hist),
        "known_ips": sorted({e["source_ip"] for e in ok if e.get("source_ip")}),
        "known_locations": sorted({e["location"] for e in ok if e.get("location")}),
        "known_devices": sorted({e["device"] for e in ok if e.get("device")}),
        "typical_login_hours_utc": sorted({parse_ts(e["timestamp"]).hour for e in ok}),
        "has_baseline": len(ok) >= 3,
    }


def filter_events(
    events: list[dict],
    *,
    user_id=None,
    source_ip=None,
    endpoint_id=None,
    start: datetime,
    end: datetime,
    event_types=None,
    limit: int = 200,
) -> list[dict]:
    out = [
        e
        for e in events
        if start <= parse_ts(e["timestamp"]) <= end
        and (user_id is None or e.get("user_id") == user_id)
        and (source_ip is None or e.get("source_ip") == source_ip)
        and (endpoint_id is None or e.get("endpoint_id") == endpoint_id)
        and (not event_types or e["event_type"] in event_types)
    ]
    out.sort(key=lambda e: e["timestamp"], reverse=True)
    return out[:limit]


_INTERNAL_NETS = [
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]


def is_internal_ip(ip: str | None) -> bool:
    """Corporate (RFC 1918 / loopback) address. Deliberately NOT ipaddress.is_private, which
    also treats documentation/test ranges like 203.0.113.0/24 as private."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return any(addr in n for n in _INTERNAL_NETS)
