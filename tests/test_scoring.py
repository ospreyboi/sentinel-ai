import pytest

from agent.scoring import POINTS, assess, classify_alert, severity_for


@pytest.mark.parametrize(
    "score,band",
    [
        (0, "low"),
        (29, "low"),
        (30, "medium"),
        (49, "medium"),
        (50, "high"),
        (74, "high"),
        (75, "critical"),
        (100, "critical"),
    ],
)
def test_severity_bands(score, band):
    assert severity_for(score) == band


def test_max_points_capped_at_100():
    assert sum(POINTS.values()) > 100  # cap is meaningful


def _ev(eid, ts, etype, **kw):
    return {"event_id": eid, "timestamp": ts, "event_type": etype, **kw}


def test_failures_then_success_from_bad_ip_is_critical():
    events = [
        _ev(
            f"F{i}",
            f"2026-12-13T08:{10 + i:02d}:00Z",
            "login_failure",
            user_id="U1",
            source_ip="203.0.113.25",
        )
        for i in range(6)
    ]
    events.append(
        _ev(
            "S1",
            "2026-12-13T08:20:00Z",
            "login_success",
            user_id="U1",
            source_ip="203.0.113.25",
            location="Unknown",
            device="X",
        )
    )
    events.append(_ev("EDR", "2026-12-13T08:15:00Z", "endpoint_alert", user_id="U1"))
    evidence = {
        "user_events": events,
        "ip_events": [],
        "user_profile": {"has_baseline": True, "known_locations": ["Pune, IN"], "known_devices": ["WIN-U1"]},
        "ip_reputation": {"203.0.113.25": {"reputation": "suspicious"}},
    }
    r = assess({"user_id": "U1", "source_ip": "203.0.113.25"}, evidence, "suspicious_login")
    names = {h["indicator"] for h in r.breakdown}
    assert names == {
        "multiple_failed_logins",
        "success_after_failures",
        "unusual_location",
        "suspicious_ip_reputation",
        "new_device",
        "related_endpoint_alert",
    }
    assert r.score == 100 and r.severity == "critical"
    assert r.category == "account_compromise"
    assert all(h["event_ids"] for h in r.breakdown)  # every indicator cites evidence


def test_no_evidence_gives_low_confidence():
    r = assess({"user_id": "U9"}, {"user_events": [], "ip_reputation": {}}, "suspicious_login")
    assert r.score == 0 and r.confidence < 0.4


def test_threat_intel_match_alone_is_not_critical():
    evidence = {"user_events": [], "ip_reputation": {"1.2.3.4": {"reputation": "malicious"}}}
    r = assess({"source_ip": "1.2.3.4"}, evidence, "suspicious_login")
    assert r.severity == "low"  # an IOC match is evidence, not proof


def test_classify_alert_types():
    assert classify_alert({"alert_type": "endpoint_alert"})[0] == "endpoint_threat"
    assert classify_alert({"alert_type": "nonsense"})[0] == "unknown"
