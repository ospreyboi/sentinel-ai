"""Website sensor: detection rules, input validation, alert bucketing and scoring."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from agent.scoring import assess
from ingestion.web import WebRequestIn, detect, request_line


def req(path="/", query="", ua="Mozilla/5.0", ip="203.0.113.7"):
    return WebRequestIn(site="demo-site.example", path=path, query=query, ip=ip, user_agent=ua)


@pytest.mark.parametrize(
    "path,query,rule",
    [
        ("/search", "q=' OR 1=1--", "sqli"),
        ("/search", "q=%27%20OR%201%3D1--", "sqli"),  # URL-encoded
        ("/search", "id=1%2520UNION%2520SELECT%2520pw", "sqli"),  # double-encoded
        ("/p", "id=1 AND SLEEP(5)", "sqli"),
        ("/search", "q=<script>alert(1)</script>", "xss"),
        ("/x", "next=javascript:alert(1)", "xss"),
        ("/../../etc/passwd", "", "path_traversal"),
        ("/.env", "", "sensitive_probe"),
        ("/wp-login.php", "", "sensitive_probe"),
        ("/.git/config", "", "sensitive_probe"),
    ],
)
def test_attack_patterns_detected(path, query, rule):
    assert rule in {d.rule for d in detect(req(path, query))}


@pytest.mark.parametrize(
    "path,query",
    [
        ("/", ""),
        ("/menu", "category=desserts"),
        ("/order", "item=paneer-tikka&qty=2"),
        ("/gallery", "page=3"),
        ("/blog/or-else-a-story", ""),
        ("/search", "q=union station select menu"),
    ],
)
def test_normal_requests_not_flagged(path, query):
    assert detect(req(path, query)) == []


def test_scanner_user_agent():
    assert [d.rule for d in detect(req(ua="sqlmap/1.8#stable"))] == ["scanner_tool"]


def test_invalid_ip_rejected():
    with pytest.raises(ValidationError):
        req(ip="not-an-ip")
    with pytest.raises(ValidationError):
        req(ip="1.2.3.4; DROP TABLE x")


def test_request_line_is_bounded():
    assert len(request_line(req(path="/a" * 1000, query="b" * 2000))) <= 1000


def test_alert_bucketing_groups_a_scan_into_one_alert():
    from backend.api.ingest import alert_id_for

    t1 = datetime(2026, 12, 25, 10, 1, 5, tzinfo=UTC)
    t2 = datetime(2026, 12, 25, 10, 9, 59, tzinfo=UTC)
    t3 = datetime(2026, 12, 25, 10, 10, 0, tzinfo=UTC)
    assert alert_id_for("203.0.113.7", t1, 10) == alert_id_for("203.0.113.7", t2, 10)
    assert alert_id_for("203.0.113.7", t1, 10) != alert_id_for("203.0.113.7", t3, 10)
    assert alert_id_for("2001:db8::1", t1, 10).count(":") == 0  # alert ids stay URL/regex safe


def _web(i, ts, etype="http_request", status=None):
    return {
        "event_id": f"W{i}",
        "timestamp": ts,
        "source": "web",
        "event_type": etype,
        "source_ip": "203.0.113.7",
        "status": status,
    }


def test_single_probe_is_medium_not_critical():
    ev = {"ip_events": [_web(1, "2026-12-25T10:00:00Z", "web_attack", "sqli")], "ip_reputation": {}}
    r = assess({"source_ip": "203.0.113.7", "timestamp": "2026-12-25T10:00:00Z"}, ev, "web_attack")
    assert [h["indicator"] for h in r.breakdown] == ["web_attack_signature"]
    assert r.severity == "medium" and r.category == "web_attack"


def test_burst_plus_probe_from_bad_ip_is_high():
    events = [_web(i, f"2026-12-25T10:0{i // 20}:{i % 60:02d}Z") for i in range(62)]
    events.append(_web(99, "2026-12-25T10:03:30Z", "web_attack", "sqli,scanner_tool"))
    ev = {"ip_events": events, "ip_reputation": {"203.0.113.7": {"reputation": "malicious"}}}
    r = assess({"source_ip": "203.0.113.7", "timestamp": "2026-12-25T10:04:00Z"}, ev, "web_attack")
    assert {h["indicator"] for h in r.breakdown} == {
        "web_attack_signature",
        "request_burst",
        "suspicious_ip_reputation",
    }
    assert r.score == 70 and r.severity == "high"
    assert "web_logs" in r.sources_available
