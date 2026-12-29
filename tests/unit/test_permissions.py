"""Role -> permission table and severity limits (pure functions)."""

import pytest

from core.security import USER_PERMISSIONS, can, can_approve


@pytest.mark.parametrize(
    "role,perm,allowed",
    [
        ("viewer", "view_incidents", True),
        ("viewer", "investigate", False),
        ("viewer", "decide", False),
        ("viewer", "view_audit", False),
        ("analyst", "investigate", True),
        ("analyst", "decide", True),
        ("analyst", "manage_users", False),
        ("analyst", "view_audit", False),
        ("admin", "manage_users", True),
        ("admin", "view_audit", True),
        (None, "view_incidents", False),
        ("superuser", "view_incidents", False),
    ],
)
def test_user_permissions(role, perm, allowed):
    assert can(role, perm) is allowed


def test_roles_are_strictly_nested():
    assert USER_PERMISSIONS["viewer"] < USER_PERMISSIONS["analyst"] < USER_PERMISSIONS["admin"]


@pytest.mark.parametrize(
    "perm", ["update_incident", "close_incident", "decide", "create_incident", "view_audit"]
)
def test_ai_agent_cannot_perform_sensitive_actions(perm):
    assert not can("ai_agent", perm)


def test_ai_agent_can_read_and_draft():
    for perm in ("read_logs", "read_threat_intel", "search_policies", "create_incident_draft"):
        assert can("ai_agent", perm)


@pytest.mark.parametrize(
    "role,severity,allowed",
    [
        ("analyst", "low", True),
        ("analyst", "medium", True),
        ("analyst", "high", False),
        ("analyst", "critical", False),
        ("admin", "critical", True),
        ("viewer", "low", False),
        ("ai_agent", "low", False),
        (None, "low", False),
    ],
)
def test_approval_limits(role, severity, allowed):
    assert can_approve(role, severity) is allowed
