"""Service-token -> role mapping for the MCP server.

Each caller presents `Authorization: Bearer <token>`. The token decides the role,
and the role decides which tools may run (core.security.ROLE_PERMISSIONS).
Upgrade path: replace StaticTokenVerifier with a JWT/OIDC verifier (e.g. Keycloak).
"""

from mcp.server.auth.provider import AccessToken

from core.config import get_settings
from core.security import constant_time_equals

ROLE_SCOPE_PREFIX = "role:"


def token_table() -> dict[str, tuple[str, str]]:
    s = get_settings()
    return {
        s.mcp_agent_token: ("sentinel-agent", "ai_agent"),
        s.mcp_analyst_token: ("analyst-console", "soc_l2"),
    }


class StaticTokenVerifier:
    """Implements the MCP SDK TokenVerifier protocol."""

    async def verify_token(self, token: str) -> AccessToken | None:
        for known, (client_id, role) in token_table().items():
            if constant_time_equals(token, known):
                return AccessToken(token=token, client_id=client_id, scopes=[f"{ROLE_SCOPE_PREFIX}{role}"])
        return None
