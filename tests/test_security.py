import pytest

from core.security import can, can_approve, hash_api_key


@pytest.mark.parametrize(
    "perm", ["update_incident", "close_incident", "approve_action", "create_incident", "view_audit"]
)
def test_ai_agent_cannot_perform_sensitive_actions(perm):
    assert not can("ai_agent", perm)


def test_ai_agent_can_read_and_draft():
    for perm in ("read_logs", "read_threat_intel", "search_policies", "create_incident_draft"):
        assert can("ai_agent", perm)


@pytest.mark.parametrize(
    "role,severity,allowed",
    [
        ("soc_l1", "low", True),
        ("soc_l1", "medium", True),
        ("soc_l1", "high", False),
        ("soc_l1", "critical", False),
        ("soc_l2", "critical", True),
        ("soc_manager", "critical", True),
        ("ai_agent", "low", False),
        (None, "low", False),
        ("unknown", "low", False),
    ],
)
def test_approval_limits(role, severity, allowed):
    assert can_approve(role, severity) is allowed


def test_api_keys_are_hashed():
    h = hash_api_key("l1-demo-key")
    assert len(h) == 64 and "l1-demo-key" not in h
