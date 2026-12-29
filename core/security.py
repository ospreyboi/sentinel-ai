"""Role-based access control shared by the backend and the MCP server.

Rule: the LLM never decides what is allowed. These checks run in server code.

Two kinds of roles:
  * USER roles: people who sign in (organization_memberships.role): admin, analyst, viewer.
  * SERVICE roles: machines calling the MCP server with a bearer token: ai_agent, analyst_console.
"""

import hmac

READ = {"view_incidents", "view_events"}

USER_PERMISSIONS: dict[str, set[str]] = {
    # Blueprint matrix:   view incidents/events | investigate | decide | manage analysts/sites | audit
    "viewer": READ,
    "analyst": READ | {"investigate", "decide"},
    "admin": READ | {"investigate", "decide", "manage_users", "manage_sites", "view_audit"},
}

SERVICE_PERMISSIONS: dict[str, set[str]] = {
    # The AI agent: read evidence, create DRAFT incidents. Nothing else.
    "ai_agent": {
        "read_logs", "read_users", "read_endpoints", "read_threat_intel",
        "read_incidents", "search_policies", "create_incident_draft",
    },
    # A trusted analyst tool (e.g. Claude Desktop pointed at the MCP server).
    "analyst_console": {
        "read_logs", "read_users", "read_endpoints", "read_threat_intel", "read_incidents",
        "search_policies", "create_incident_draft", "create_incident", "update_incident", "close_incident",
    },
}  # fmt: skip

ROLE_PERMISSIONS = {**USER_PERMISSIONS, **SERVICE_PERMISSIONS}

# "Execute approved remediation: Analyst = Restricted" -> analysts decide low/medium findings only.
APPROVAL_LIMITS: dict[str, set[str]] = {
    "analyst": {"low", "medium"},
    "admin": {"low", "medium", "high", "critical"},
}


def can(role: str | None, permission: str) -> bool:
    return role is not None and permission in ROLE_PERMISSIONS.get(role, set())


def can_approve(role: str | None, severity: str) -> bool:
    return role in APPROVAL_LIMITS and severity.lower() in APPROVAL_LIMITS[role]


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
