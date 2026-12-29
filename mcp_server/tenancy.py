"""Which organization an MCP call is for.

Callers are trusted services (bearer token checked first by the MCP SDK). The SentinelAI
agent sends `X-Tenant: <organization slug>`, taken from the investigation it is working on,
which the backend set from the signed-in user's organization. The LLM never chooses it.

This ASGI middleware stores the value in a context variable for the duration of the request;
tools read it with current_tenant().
"""

import re
from contextvars import ContextVar

from core.config import get_settings

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,49}$")
_tenant: ContextVar[str | None] = ContextVar("mcp_tenant", default=None)


def current_tenant() -> str:
    return _tenant.get() or get_settings().tenant_id


class TenantMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        raw = dict(scope.get("headers") or []).get(b"x-tenant", b"").decode("latin-1").strip()
        if raw and not _SLUG.match(raw):
            body = b'{"error":"invalid X-Tenant"}'
            await send({"type": "http.response.start", "status": 400,
                        "headers": [(b"content-type", b"application/json")]})  # fmt: skip
            return await send({"type": "http.response.body", "body": body})
        token = _tenant.set(raw or None)
        try:
            await self.app(scope, receive, send)
        finally:
            _tenant.reset(token)
