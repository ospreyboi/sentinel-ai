"""End-to-end against real Postgres + MCP server + API (subprocesses).

Run:  RUN_INTEGRATION=1 pytest tests/test_integration.py -v
Needs DATABASE_URL pointing at a Postgres with pgvector (docker compose up db).
"""

import json
import os
import subprocess
import sys
import time

import httpx
import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.getenv("RUN_INTEGRATION") != "1", reason="set RUN_INTEGRATION=1"),
]
API, MCP = "http://localhost:8000", "http://localhost:8001"
L1, L2, MGR = ({"X-API-Key": k} for k in ("l1-demo-key", "l2-demo-key", "mgr-demo-key"))


def _wait(url: str, timeout: float = 30) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if httpx.get(url, timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{url} did not become healthy")


@pytest.fixture(scope="module")
def stack():
    env = {**os.environ, "EMBEDDING_BACKEND": "hash", "LLM_MODEL": "", "WEB_SETTLE_S": "1"}
    subprocess.run([sys.executable, "-m", "scripts.seed"], env=env, check=True)
    procs = [
        subprocess.Popen([sys.executable, "-m", "mcp_server.server"], env=env),
        subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app", "--port", "8000"], env=env),
    ]
    try:
        _wait(f"{MCP}/health")
        _wait(f"{API}/health")
        yield
    finally:
        for p in procs:
            p.terminate()
            p.wait(10)


async def _mcp_call(token: str, tool: str, args: dict):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async with (
        streamablehttp_client(f"{MCP}/mcp", headers={"Authorization": f"Bearer {token}"}) as (r, w, _),
        ClientSession(r, w) as s,
    ):
        await s.initialize()
        res = await s.call_tool(tool, args)
        return res.isError, json.loads(res.content[0].text) if not res.isError else res.content[0].text


async def test_mcp_permissions_and_idempotency(stack):
    agent = "dev-agent-token-change-me"
    err, rep = await _mcp_call(agent, "get_ip_reputation", {"ip_address": "203.0.113.25"})
    assert not err and rep["reputation"] == "suspicious"
    args = {
        "source_alert_id": "IT-1",
        "title": "Integration test",
        "description": "x",
        "severity": "high",
        "confidence": 0.5,
        "risk_score": 55,
    }
    _, first = await _mcp_call(agent, "create_security_incident", args)
    _, second = await _mcp_call(agent, "create_security_incident", args)
    assert first["created"] and not second["created"]
    assert first["incident_id"] == second["incident_id"] and first["status"] == "draft"
    err, msg = await _mcp_call(
        agent, "update_incident_status", {"incident_id": first["incident_id"], "status": "closed"}
    )
    assert err and "may not call" in msg


def test_unauthenticated_mcp_rejected(stack):
    r = httpx.post(f"{MCP}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401


def test_full_investigation_flow(stack):
    c = httpx.Client(base_url=API, timeout=60)
    assert c.get("/api/stats").status_code == 401
    alert = next(s for s in c.get("/api/scenarios", headers=L1).json() if s["id"] == "S01")
    inv = c.post("/api/alerts", json=alert["alert"], headers=L1).json()["investigation_id"]
    for _ in range(40):
        d = c.get(f"/api/investigations/{inv}", headers=L1).json()
        if d["status"] == "awaiting_approval":
            break
        time.sleep(0.5)
    assert d["severity"] == "critical" and d["incident_id"]
    # L1 may not decide on critical findings - enforced server-side
    assert (
        c.post(f"/api/investigations/{inv}/decision", json={"decision": "approve"}, headers=L1).status_code
        == 403
    )
    r = c.post(f"/api/investigations/{inv}/decision", json={"decision": "approve"}, headers=L2)
    assert r.json()["status"] == "approved"
    assert (
        c.post(f"/api/investigations/{inv}/decision", json={"decision": "approve"}, headers=L2).status_code
        == 409
    )
    assert c.get("/api/audit", headers=L1).status_code == 403
    actions = {a["action"] for a in c.get("/api/audit", headers=MGR).json()}
    assert {"alert:submit", "approval:denied", "approval:approve"} <= actions


def test_website_sensor_ingest(stack):
    c = httpx.Client(base_url=API, timeout=30)
    body = {
        "site": "demo-site.example",
        "path": "/search",
        "query": "q=' OR 1=1--",
        "ip": "203.0.113.77",
        "country": "NL",
        "user_agent": "sqlmap/1.8",
    }
    assert c.post("/api/ingest/web", json=body).status_code == 401  # no token
    assert c.post("/api/ingest/web", json=body, headers={"X-Ingest-Token": "wrong"}).status_code == 401
    tok = {"X-Ingest-Token": "dev-ingest-token-change-me"}
    assert c.post("/api/ingest/web", json={**body, "ip": "nope"}, headers=tok).status_code == 422
    ok = c.post(
        "/api/ingest/web", json={**body, "query": "page=2", "user_agent": "Mozilla/5.0"}, headers=tok
    ).json()
    assert ok["detections"] == [] and "alert_id" not in ok
    first = c.post("/api/ingest/web", json=body, headers=tok).json()
    second = c.post("/api/ingest/web", json=body, headers=tok).json()
    assert "sqli" in first["detections"] and first["alert_id"] == second["alert_id"]  # one alert per bucket
    for _ in range(40):
        rows = c.get("/api/investigations", headers=L2).json()
        inv = next((r for r in rows if r["alert_id"] == first["alert_id"]), None)
        if inv and inv["status"] == "awaiting_approval":
            break
        time.sleep(0.5)
    assert inv["category"] == "web_attack" and inv["severity"] == "medium"
    assert sum(r["alert_id"] == first["alert_id"] for r in rows) == 1
