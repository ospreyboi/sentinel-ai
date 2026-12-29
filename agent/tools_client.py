"""How the agent talks to the MCP server.

Evidence collection is deterministic (LangGraph decides which tools to call, not the LLM),
so we use the MCP client session directly. The `ToolClient` protocol lets tests and the
evaluation harness swap in an in-memory implementation.
"""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Protocol

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


class ToolError(RuntimeError):
    pass


class BoundTools(Protocol):
    async def call(self, name: str, args: dict[str, Any]) -> dict: ...


class ToolClient(Protocol):
    def connect(self, tenant: str | None = None) -> Any: ...  # async ctx manager yielding BoundTools


class _Session:
    def __init__(self, session: ClientSession):
        self._s = session

    async def call(self, name: str, args: dict[str, Any]) -> dict:
        res = await self._s.call_tool(name, args)
        text = "".join(getattr(c, "text", "") for c in res.content)
        if res.isError:
            raise ToolError(f"{name}: {text}")
        if isinstance(res.structuredContent, dict):
            sc = res.structuredContent
            return sc["result"] if set(sc) == {"result"} else sc
        return json.loads(text)


class MCPToolClient:
    def __init__(self, url: str, token: str, timeout_s: float = 30):
        self.url, self.token, self.timeout_s = url, token, timeout_s

    @asynccontextmanager
    async def connect(self, tenant: str | None = None) -> AsyncIterator[_Session]:
        """`tenant` comes from the investigation (backend, authenticated context), never the LLM."""
        headers = {"Authorization": f"Bearer {self.token}"}
        if tenant:
            headers["X-Tenant"] = tenant
        async with streamablehttp_client(self.url, headers=headers, timeout=self.timeout_s) as (
            read,
            write,
            _,
        ):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield _Session(session)
