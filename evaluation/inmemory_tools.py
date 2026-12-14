"""In-memory implementation of the MCP tool contracts (same inputs/outputs as mcp_server.tools).

Lets the full LangGraph workflow run in tests and evaluation with no database, network or
LLM. Shares core.analytics with the real server so behaviour stays identical.
"""

import ipaddress
import math
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from agent.tools_client import ToolError
from core.analytics import build_user_profile, filter_events, is_internal_ip, parse_ts
from data.synthetic import THREAT_INTEL, build_baseline_events, build_users
from rag.embeddings import HashEmbeddings
from rag.ingestion import parse_front_matter, split_policy

POLICY_DIR = Path(__file__).resolve().parents[1] / "data" / "policies"


class _PolicyIndex:
    def __init__(self):
        self.emb, self.chunks = HashEmbeddings(), []
        for path in sorted(POLICY_DIR.glob("*.md")):
            meta, body = parse_front_matter(path.read_text())
            for i, c in enumerate(split_policy(body, {})):
                text = f"{meta['title']} - {c.metadata.get('section', '')}\n{c.page_content}"
                self.chunks.append(
                    (
                        {
                            "content": c.page_content,
                            "document_id": path.stem,
                            "title": meta["title"],
                            "version": meta["version"],
                            "section": c.metadata.get("section", ""),
                            "chunk_index": i,
                            "citation": f"{meta['title']} v{meta['version']}, "
                            f"{c.metadata.get('section', '')}",
                        },
                        self.emb.embed_query(text),
                    )
                )

    def search(self, query: str, k: int) -> list[dict]:
        q = self.emb.embed_query(query)
        scored = sorted(
            ((sum(a * b for a, b in zip(q, v, strict=True)), d) for d, v in self.chunks), key=lambda x: -x[0]
        )
        return [{**d, "score": round(s, 3)} for s, d in scored[:k] if not math.isnan(s)]


_POLICIES: _PolicyIndex | None = None
_BASELINE: list[dict] | None = None


class InMemoryTools:
    def __init__(
        self,
        extra_events: list[dict] | None = None,
        role: str = "ai_agent",
        fail_tools: set[str] | None = None,
    ):
        global _POLICIES, _BASELINE
        _POLICIES = _POLICIES or _PolicyIndex()
        _BASELINE = _BASELINE if _BASELINE is not None else build_baseline_events()
        self.events = _BASELINE + (extra_events or [])
        self.users = {u["id"]: u for u in build_users()}
        self.ti = {t["ioc"]: t for t in THREAT_INTEL}
        self.incidents: dict[str, dict] = {}
        self.role, self.fail_tools = role, fail_tools or set()
        self.calls: list[tuple[str, dict]] = []

    @asynccontextmanager
    async def connect(self):
        yield self

    async def call(self, name: str, args: dict) -> dict:
        self.calls.append((name, args))
        if name in self.fail_tools:
            raise ToolError(f"{name}: simulated outage")
        return getattr(self, name)(**args)

    # --- tool contracts -------------------------------------------------------------
    def search_security_logs(
        self,
        user_id=None,
        source_ip=None,
        endpoint_id=None,
        end_time=None,
        hours_back=24,
        event_types=None,
        limit=200,
    ):
        end = parse_ts(end_time)
        ev = filter_events(
            self.events,
            user_id=user_id,
            source_ip=source_ip,
            endpoint_id=endpoint_id,
            start=end - timedelta(hours=hours_back),
            end=end,
            event_types=event_types,
            limit=limit,
        )
        return {"count": len(ev), "events": ev}

    def get_user_activity(self, user_id, as_of=None, days=14):
        ts = parse_ts(as_of)
        u = self.users.get(user_id)
        user = (
            {
                "user_id": u["id"],
                "department": u["department"],
                "role": u["role"],
                "home_location": u["home_location"],
            }
            if u
            else None
        )
        hist = [e for e in self.events if e.get("user_id") == user_id and e["source"] == "auth"]
        return build_user_profile(user, hist, ts, days)

    def get_endpoint_details(self, endpoint_id):
        uid = endpoint_id.removeprefix("EP-")
        if uid not in self.users:
            return {"found": False, "endpoint_id": endpoint_id}
        return {
            "found": True,
            "endpoint_id": endpoint_id,
            "hostname": f"WIN-{uid}",
            "owner_user_id": uid,
            "os": "Windows 11",
            "network_segment": "corp-users",
            "criticality": "standard",
        }

    def get_ip_reputation(self, ip_address):
        ip = str(ipaddress.ip_address(ip_address))
        if ip in self.ti:
            t = self.ti[ip]
            return {
                "ip": ip,
                "found": True,
                "reputation": t["reputation"],
                "risk_score": t["risk_score"],
                "description": t["description"],
            }
        return {
            "ip": ip,
            "found": False,
            "risk_score": 0,
            "reputation": "internal" if is_internal_ip(ip) else "unknown",
        }

    def search_security_policies(self, query, k=4):
        res = _POLICIES.search(query, k)
        return {"count": len(res), "results": res}

    def create_security_incident(
        self,
        source_alert_id,
        title,
        description,
        severity,
        confidence,
        risk_score,
        affected_user_id=None,
        event_ids=(),
    ):
        if self.role not in {"ai_agent", "soc_l1", "soc_l2", "soc_manager"}:
            raise ToolError("denied")
        if source_alert_id in self.incidents:
            return {"created": False, **self.incidents[source_alert_id]}
        inc = {
            "incident_id": str(uuid.uuid4()),
            "source_alert_id": source_alert_id,
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "risk_score": risk_score,
            "affected_user_id": affected_user_id,
            "status": "draft" if self.role == "ai_agent" else "confirmed",
            "event_ids": list(event_ids),
        }
        self.incidents[source_alert_id] = inc
        return {"created": True, **inc}
