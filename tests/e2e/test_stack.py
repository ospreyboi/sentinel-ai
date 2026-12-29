"""End-to-end against real Postgres + MCP server + API (subprocesses).

Run:  RUN_INTEGRATION=1 pytest tests/e2e -v
Uses the throwaway test database (TEST_DATABASE_URL, see tests/conftest.py): it is
re-created, migrated and seeded with the demo accounts (DEMO_MODE=true for this run only).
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
ORIGIN = {"Origin": "http://testserver"}  # in FRONTEND_ORIGIN for the test run
DEMO_PW = "SentinelDemo!2026"


def _session(email: str) -> tuple[httpx.Client, dict]:
    """A signed-in browser: cookie jar + the headers an unsafe request needs."""
    c = httpx.Client(base_url=API, timeout=60)
    r = c.post("/api/auth/login", json={"email": email, "password": DEMO_PW}, headers=ORIGIN)
    assert r.status_code == 200, r.text
    return c, ORIGIN | {"X-CSRF-Token": c.cookies["sentinel_csrf"]}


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
    from tests.db import recreate_database

    env = {
        **os.environ,
        "EMBEDDING_BACKEND": "hash",
        "LLM_MODEL": "",
        "WEB_SETTLE_S": "1",
        "DEMO_MODE": "true",
    }
    from sqlalchemy.engine import make_url

    owner = env["DATABASE_URL"]
    recreate_database(owner)
    # migrate + seed as the schema owner; the services run as the data-only app account
    env |= {"APP_DB_USER": "sentinel_app_e2e", "APP_DB_PASSWORD": "e2e-app-pw"}
    subprocess.run([sys.executable, "-m", "scripts.migrate"], env=env, check=True)
    subprocess.run([sys.executable, "-m", "scripts.seed"], env=env, check=True)
    app_url = make_url(owner).set(username="sentinel_app_e2e", password="e2e-app-pw")
    svc_env = env | {"DATABASE_URL": app_url.render_as_string(hide_password=False)}
    procs = [
        subprocess.Popen([sys.executable, "-m", "mcp_server.server"], env=svc_env),
        subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.main:app", "--port", "8000"], env=svc_env
        ),
    ]
    try:
        _wait(f"{MCP}/health")
        _wait(f"{API}/health/ready")
        yield
    finally:
        for p in procs:
            p.terminate()
            p.wait(10)


async def _mcp_call(token: str, tool: str, args: dict, tenant: str | None = None):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async with (
        streamablehttp_client(
            f"{MCP}/mcp",
            headers={"Authorization": f"Bearer {token}"} | ({"X-Tenant": tenant} if tenant else {}),
        ) as (r, w, _),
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


async def test_mcp_data_is_scoped_to_the_tenant_header(stack):
    agent = "dev-agent-token-change-me"
    _, acme = await _mcp_call(agent, "get_user_activity", {"user_id": "U1042"}, tenant="acme")
    _, other = await _mcp_call(agent, "get_user_activity", {"user_id": "U1042"}, tenant="globex")
    assert acme.get("found", True) and acme != other
    assert other.get("found") is False or not other.get("events")


def test_mcp_rejects_a_malformed_tenant(stack):
    r = httpx.post(f"{MCP}/mcp", headers={"X-Tenant": "../etc"}, json={})
    assert r.status_code == 400


def test_unauthenticated_mcp_rejected(stack):
    r = httpx.post(f"{MCP}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401


def test_full_investigation_flow(stack):
    assert httpx.get(f"{API}/api/stats").status_code == 401
    analyst, a_hdr = _session("analyst@demo.sentinel")
    admin, adm_hdr = _session("admin@demo.sentinel")
    viewer, v_hdr = _session("viewer@demo.sentinel")
    alert = next(s for s in analyst.get("/api/scenarios").json() if s["id"] == "S01")
    assert viewer.post("/api/alerts", json=alert["alert"], headers=v_hdr).status_code == 403
    inv = analyst.post("/api/alerts", json=alert["alert"], headers=a_hdr).json()["investigation_id"]
    for _ in range(40):
        d = analyst.get(f"/api/investigations/{inv}").json()
        if d["status"] == "awaiting_approval":
            break
        time.sleep(0.5)
    assert d["severity"] == "critical" and d["incident_id"]
    # analysts may not decide on critical findings - enforced server-side
    decide = f"/api/investigations/{inv}/decision"
    assert analyst.post(decide, json={"decision": "approve"}, headers=a_hdr).status_code == 403
    assert admin.post(decide, json={"decision": "approve"}, headers=adm_hdr).json()["status"] == "approved"
    assert admin.post(decide, json={"decision": "approve"}, headers=adm_hdr).status_code == 409
    assert analyst.get("/api/audit").status_code == 403
    actions = {a["action"] for a in admin.get("/api/audit").json()}
    assert {"alert:submit", "approval:denied", "approval:approve", "auth.login.success"} <= actions


def test_website_sensor_ingest(stack):
    c = httpx.Client(base_url=API, timeout=30)
    admin, _ = _session("admin@demo.sentinel")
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
        rows = admin.get("/api/investigations").json()
        inv = next((r for r in rows if r["alert_id"] == first["alert_id"]), None)
        if inv and inv["status"] == "awaiting_approval":
            break
        time.sleep(0.5)
    assert inv["category"] == "web_attack" and inv["severity"] == "medium"
    assert sum(r["alert_id"] == first["alert_id"] for r in rows) == 1
