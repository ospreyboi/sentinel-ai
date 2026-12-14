"""Role-based access control shared by the MCP server and the backend.

Rule: the LLM never decides what is allowed. These checks run in server code.
"""

import hashlib
import hmac

# Permission matrix (see README "Security model").
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "ai_agent": {
        "read_logs",
        "read_users",
        "read_endpoints",
        "read_threat_intel",
        "read_incidents",
        "search_policies",
        "create_incident_draft",
    },
    "soc_l1": {
        "read_logs",
        "read_users",
        "read_endpoints",
        "read_threat_intel",
        "read_incidents",
        "search_policies",
        "create_incident_draft",
        "create_incident",
        "approve_action",
    },
    "soc_l2": {
        "read_logs",
        "read_users",
        "read_endpoints",
        "read_threat_intel",
        "read_incidents",
        "search_policies",
        "create_incident_draft",
        "create_incident",
        "approve_action",
        "update_incident",
        "close_incident",
    },
}
ROLE_PERMISSIONS["soc_manager"] = set(ROLE_PERMISSIONS["soc_l2"]) | {"view_audit"}

ANALYST_ROLES = {"soc_l1", "soc_l2", "soc_manager"}

# L1 analysts may only approve low/medium findings ("Limited" in the blueprint).
APPROVAL_LIMITS: dict[str, set[str]] = {
    "soc_l1": {"low", "medium"},
    "soc_l2": {"low", "medium", "high", "critical"},
    "soc_manager": {"low", "medium", "high", "critical"},
}


def can(role: str | None, permission: str) -> bool:
    return role is not None and permission in ROLE_PERMISSIONS.get(role, set())


def can_approve(role: str | None, severity: str) -> bool:
    return role in APPROVAL_LIMITS and severity.lower() in APPROVAL_LIMITS[role]


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
