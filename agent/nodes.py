"""LangGraph nodes. Each node: (state) -> partial state update.

Dependencies (MCP tool client, optional LLM) are injected via `AgentDeps`, so the same
graph runs against the real MCP server in production and an in-memory double in tests.
"""

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from langchain_core.language_models import BaseChatModel
from langgraph.types import interrupt

from agent import scoring
from agent.guardrails import detect_injection, event_for_llm, scan_events
from agent.prompts import REPORT_SYSTEM_PROMPT, REPORT_USER_TEMPLATE, InvestigationNarrative
from agent.state import Alert, InvestigationState
from agent.tools_client import ToolClient
from core.analytics import is_internal_ip

log = logging.getLogger("sentinel.agent")

MAX_EVIDENCE_ATTEMPTS = 3
DEFAULT_LOOKBACK_H = 24
LOW_CONFIDENCE = 0.40

POLICY_QUERIES = {
    "account_compromise": "account compromise containment password reset revoke sessions escalation",
    "brute_force": "password spray brute force thresholds response block source IP",
    "suspicious_login": "suspicious login triage single weak signal verify with user",
    "endpoint_threat": "endpoint threat command and control isolation containment evidence",
    "network_anomaly": "network anomaly investigation",
    "web_attack": "website attack injection scanning block source IP hosting firewall",
}


@dataclass
class AgentDeps:
    tools: ToolClient
    llm: BaseChatModel | None = None
    llm_name: str = "none"
    llm_timeout_s: float = 45


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _trace(step: str, detail: str, **extra: Any) -> dict:
    return {"trace": [{"step": step, "detail": detail, "at": _now(), **extra}]}


def _is_external(ip: str | None) -> bool:
    return bool(ip) and not is_internal_ip(ip)


def make_nodes(deps: AgentDeps) -> dict[str, Any]:
    # ------------------------------------------------------------------ 1. ingest
    async def ingest_alert(state: InvestigationState) -> dict:
        alert = Alert.model_validate(state["alert"]).model_dump()  # raises on bad schema
        injection = [
            {"event_id": "ALERT", "field": "description", "matches": hits}
            for hits in [detect_injection(alert["description"])]
            if hits
        ]
        return {
            "alert": alert,
            "evidence_attempts": 0,
            "lookback_hours": DEFAULT_LOOKBACK_H,
            "injection_findings": injection,
            "status": "running",
            **_trace("ingest_alert", f"validated alert {alert['alert_id']}"),
        }

    # ------------------------------------------------------------------ 2. classify
    async def classify(state: InvestigationState) -> dict:
        category, initial = scoring.classify_alert(state["alert"])
        a = state["alert"]
        entities = {k: a.get(k) for k in ("user_id", "source_ip", "endpoint_id") if a.get(k)}
        return {
            "alert_category": category,
            "initial_severity": initial,
            "entities": entities,
            **_trace("classify_alert", f"category={category}, initial={initial}", entities=entities),
        }

    # ------------------------------------------------------------------ 3. evidence
    async def collect_evidence(state: InvestigationState) -> dict:
        a, hours = state["alert"], state["lookback_hours"]
        ev: dict[str, Any] = {
            "user_events": [],
            "ip_events": [],
            "endpoint_events": [],
            "user_profile": None,
            "endpoint": None,
            "ip_reputation": {},
        }
        errors, calls = [], 0
        async with deps.tools.connect(tenant=state.get("tenant")) as t:

            async def safe(name: str, args: dict) -> dict | None:
                nonlocal calls
                calls += 1
                try:
                    return await t.call(name, args)
                except Exception as exc:  # one failing tool must not sink the investigation
                    errors.append(f"{name}: {exc}")
                    return None

            window = {"end_time": a["timestamp"], "hours_back": hours}
            if a.get("user_id"):
                r = await safe("search_security_logs", {"user_id": a["user_id"], **window})
                ev["user_events"] = (r or {}).get("events", [])
                ev["user_profile"] = await safe(
                    "get_user_activity", {"user_id": a["user_id"], "as_of": a["timestamp"]}
                )
            if a.get("source_ip"):
                r = await safe("search_security_logs", {"source_ip": a["source_ip"], **window})
                ev["ip_events"] = (r or {}).get("events", [])
            if a.get("endpoint_id"):
                r = await safe("search_security_logs", {"endpoint_id": a["endpoint_id"], **window})
                ev["endpoint_events"] = (r or {}).get("events", [])
                ev["endpoint"] = await safe("get_endpoint_details", {"endpoint_id": a["endpoint_id"]})
            ips = [a.get("source_ip")] + [e.get("dest_ip") for e in scoring.all_events(ev)]
            for ip in list(dict.fromkeys(i for i in ips if i))[:6]:
                if ip == a.get("source_ip") or _is_external(ip):
                    rep = await safe("get_ip_reputation", {"ip_address": ip})
                    if rep:
                        ev["ip_reputation"][ip] = rep
        n = len(scoring.all_events(ev))
        return {
            "evidence": ev,
            "evidence_attempts": state["evidence_attempts"] + 1,
            "errors": errors,
            **_trace(
                "collect_evidence",
                f"{calls} MCP tool calls, {n} events, lookback={hours}h",
                tool_errors=len(errors),
            ),
        }

    async def expand_search(state: InvestigationState) -> dict:
        new = state["lookback_hours"] * 3
        return {
            "lookback_hours": new,
            **_trace("expand_search", f"insufficient evidence; widening window to {new}h"),
        }

    # ------------------------------------------------------------------ 4. correlate
    async def correlate(state: InvestigationState) -> dict:
        a, events = state["alert"], scoring.all_events(state["evidence"])
        timeline = []
        for e in events:
            links = [k for k in ("user_id", "source_ip", "endpoint_id") if a.get(k) and e.get(k) == a.get(k)]
            if a.get("source_ip") and e.get("dest_ip") == a.get("source_ip"):
                links.append("dest_ip")
            timeline.append({**e, "links": links})
        injections = state.get("injection_findings", []) + scan_events(events)
        return {
            "timeline": timeline[-200:],
            "injection_findings": injections,
            **_trace(
                "correlate_events",
                f"{len(timeline)} correlated events, {len(injections)} prompt-injection finding(s)",
            ),
        }

    # ------------------------------------------------------------------ 5. risk
    async def assess_risk(state: InvestigationState) -> dict:
        r = scoring.assess(state["alert"], state["evidence"], state["alert_category"])
        reasons = []
        if r.severity != "low":
            reasons.append(f"severity {r.severity}")
        if r.confidence < LOW_CONFIDENCE:
            reasons.append(f"low confidence {r.confidence}")
        if state.get("injection_findings"):
            reasons.append("prompt-injection content in telemetry")
        return {
            "risk_score": r.score,
            "severity": r.severity,
            "confidence": r.confidence,
            "alert_category": r.category,
            "score_breakdown": r.breakdown,
            "needs_review": bool(reasons),
            "review_reasons": reasons,
            **_trace(
                "assess_risk",
                f"score={r.score} severity={r.severity} "
                f"confidence={r.confidence} sources={r.sources_available}",
            ),
        }

    # ------------------------------------------------------------------ 6. RAG
    async def retrieve_policies(state: InvestigationState) -> dict:
        queries = [
            (POLICY_QUERIES.get(state["alert_category"], "incident response"), 3),
            ("severity confidence human review requirement", 1),
        ]
        found, errors = {}, []
        async with deps.tools.connect(tenant=state.get("tenant")) as t:
            for q, k in queries:
                try:
                    for p in (await t.call("search_security_policies", {"query": q, "k": k}))["results"]:
                        found.setdefault((p["document_id"], p["chunk_index"]), p)
                except Exception as exc:
                    errors.append(f"search_security_policies: {exc}")
        policies = list(found.values())
        return {
            "policies": policies,
            "errors": errors,
            **_trace(
                "retrieve_policies",
                f"{len(policies)} policy excerpts",
                citations=[p["citation"] for p in policies],
            ),
        }

    # ------------------------------------------------------------------ 7. report
    async def generate_report(state: InvestigationState) -> dict:
        report, errors = None, []
        if deps.llm is not None:
            try:
                report = await asyncio.wait_for(_llm_report(deps, state), deps.llm_timeout_s)
                report["generated_by"] = f"llm:{deps.llm_name}"
            except Exception as exc:  # model outage / timeout / bad output -> template
                errors.append(f"llm_report: {type(exc).__name__}: {exc}")
        if report is None:
            report = template_report(state)
        report = validate_citations(report, state)
        report["score_breakdown"] = state.get("score_breakdown", [])
        return {
            "report": report,
            "errors": errors,
            **_trace(
                "generate_report",
                f"report by {report['generated_by']}; "
                f"citations valid {report['citation_check']['findings_valid']}/"
                f"{report['citation_check']['findings_total']}",
            ),
        }

    # ------------------------------------------------------------------ 8. incident
    async def create_incident_draft(state: InvestigationState) -> dict:
        a = state["alert"]
        subject = a.get("user_id") or a.get("endpoint_id") or a.get("source_ip") or "unknown"
        ids = [i for h in state.get("score_breakdown", []) for i in h["event_ids"]]
        args = {
            "source_alert_id": a["alert_id"],
            "title": f"[{state['severity'].upper()}] "
            f"{state['alert_category'].replace('_', ' ').title()} - {subject}",
            "description": state["report"]["executive_summary"][:8000],
            "severity": state["severity"],
            "confidence": state["confidence"],
            "risk_score": state["risk_score"],
            "affected_user_id": a.get("user_id"),
            "event_ids": list(dict.fromkeys(ids)),
        }
        async with deps.tools.connect(tenant=state.get("tenant")) as t:
            incident = await t.call("create_security_incident", args)  # idempotent server-side
        return {
            "incident": incident,
            **_trace(
                "create_incident_draft",
                f"incident {incident['incident_id']} "
                f"({'created' if incident.get('created') else 'existing'}, "
                f"status={incident['status']})",
            ),
        }

    # ------------------------------------------------------------------ 9. human
    async def human_review(state: InvestigationState) -> dict:
        # interrupt() pauses the graph and checkpoints state. The node re-runs from the top
        # on resume, so nothing with side effects may happen before this line.
        decision = interrupt(
            {
                "type": "approval_request",
                "investigation_id": state.get("investigation_id"),
                "incident_id": (state.get("incident") or {}).get("incident_id"),
                "severity": state["severity"],
                "risk_score": state["risk_score"],
                "confidence": state["confidence"],
                "review_reasons": state["review_reasons"],
                "summary": state["report"]["executive_summary"],
                "proposed_actions": state["report"]["recommended_actions"],
            }
        )
        return {
            "analyst_decision": decision,
            **_trace(
                "human_review",
                f"{decision.get('decision')} by "
                f"{decision.get('analyst_id')} ({decision.get('analyst_role')})",
            ),
        }

    # ------------------------------------------------------------------ 10. finalize
    async def finalize(state: InvestigationState) -> dict:
        if not state.get("needs_review"):
            status = "closed_benign"
        else:
            status = (
                "approved"
                if (state.get("analyst_decision") or {}).get("decision") == "approve"
                else "rejected"
            )
        return {"status": status, **_trace("finalize", f"workflow complete: {status}")}

    return {
        "ingest_alert": ingest_alert,
        "classify_alert": classify,
        "collect_evidence": collect_evidence,
        "expand_search": expand_search,
        "correlate_events": correlate,
        "assess_risk": assess_risk,
        "retrieve_policies": retrieve_policies,
        "generate_report": generate_report,
        "create_incident_draft": create_incident_draft,
        "human_review": human_review,
        "finalize": finalize,
    }


# ---------------------------------------------------------------------- routers
def route_after_evidence(state: InvestigationState) -> str:
    has_events = bool(scoring.all_events(state["evidence"]))
    if not has_events and state["evidence_attempts"] < MAX_EVIDENCE_ATTEMPTS:
        return "expand_search"
    return "correlate_events"


def route_after_risk(state: InvestigationState) -> str:
    return "retrieve_policies" if state["needs_review"] else "generate_report"


def route_after_report(state: InvestigationState) -> str:
    return "create_incident_draft" if state["needs_review"] else "finalize"


# ---------------------------------------------------------------------- report helpers
async def _llm_report(deps: AgentDeps, state: InvestigationState) -> dict:
    ev = state["evidence"]
    profile = ev.get("user_profile") or {}
    msg = REPORT_USER_TEMPLATE.format(
        alert=json.dumps({k: v for k, v in state["alert"].items() if k != "description"}),
        score=state["risk_score"],
        severity=state["severity"],
        confidence=state["confidence"],
        category=state["alert_category"],
        breakdown="\n".join(
            f"- {h['indicator']} (+{h['points']}): {h['reason']} [events: {', '.join(h['event_ids'][:6])}]"
            for h in state.get("score_breakdown", [])
        )
        or "- none",
        timeline=json.dumps([event_for_llm(e) for e in state["timeline"][-40:]], indent=0),
        threat_intel=json.dumps(ev.get("ip_reputation", {})),
        baseline=json.dumps(
            {
                k: profile.get(k)
                for k in ("known_locations", "known_devices", "typical_login_hours_utc", "has_baseline")
            }
        ),
        injection=json.dumps(state.get("injection_findings", [])),
        policies="\n\n".join(f"[{p['citation']}]\n{p['content']}" for p in state.get("policies", []))
        or "(none retrieved)",
    )
    structured = deps.llm.with_structured_output(InvestigationNarrative)
    result = await structured.ainvoke([("system", REPORT_SYSTEM_PROMPT), ("human", msg)])
    return InvestigationNarrative.model_validate(result).model_dump()


ACTIONS = {
    "account_compromise": [
        ("Verify with the user whether the login was theirs", "account-compromise"),
        ("Request password reset and session revocation (needs approval)", "account-compromise"),
        ("Preserve 14 days of authentication logs for the user", "account-compromise"),
    ],
    "brute_force": [
        ("Request a perimeter block of the source IP (needs approval)", "brute-force"),
        ("Check every targeted account for a later successful login", "brute-force"),
    ],
    "suspicious_login": [("Confirm the activity with the user", "account-compromise")],
    "web_attack": [
        ("Block the source IP in the hosting provider's firewall (needs approval)", "web-attack"),
        ("Check the targeted pages and API endpoints for injection flaws", "web-attack"),
        ("Confirm no secrets or admin codes are shipped in client-side code", "web-attack"),
    ],
    "endpoint_threat": [
        ("Request host isolation via EDR (needs approval)", "endpoint-threat"),
        ("Preserve process tree and network records", "endpoint-threat"),
    ],
}


def template_report(state: InvestigationState) -> dict:
    """Deterministic report used when no LLM is configured or the LLM fails."""
    sev, score, conf = state["severity"], state["risk_score"], state["confidence"]
    hits = state.get("score_breakdown", [])
    who = state["alert"].get("user_id") or state["alert"].get("endpoint_id") or "the entity"
    summary = (
        f"Alert {state['alert']['alert_id']} for {who} was assessed as "
        f"{sev.upper()} (score {score}/100, confidence {conf}). "
    )
    summary += (
        "Triggered indicators: " + "; ".join(h["reason"] for h in hits) + "."
        if hits
        else "No risk indicators were triggered by the available evidence."
    )
    if state.get("injection_findings"):
        summary += " Instruction-like text was found in telemetry and ignored."
    by_doc = {p["document_id"]: p["citation"] for p in state.get("policies", [])}
    actions = []
    if state.get("needs_review"):
        for text, doc in ACTIONS.get(state["alert_category"], []):
            actions.append(
                {
                    "action": text,
                    "rationale": "Per policy for this category.",
                    "policy_citation": by_doc.get(doc),
                }
            )
    questions = []
    if conf < LOW_CONFIDENCE:
        questions.append("Evidence is thin: is telemetry missing for this user or IP?")
    return {
        "generated_by": "template",
        "executive_summary": summary,
        "key_findings": [{"statement": h["reason"], "event_ids": h["event_ids"]} for h in hits],
        "recommended_actions": actions,
        "open_questions": questions,
    }


def validate_citations(report: dict, state: InvestigationState) -> dict:
    """Citation correctness: keep only event IDs / policy citations that exist in the evidence.
    The LLM can still be wrong, but it cannot point the analyst at evidence that isn't there."""
    valid_ids = {e["event_id"] for e in state.get("timeline", [])}
    valid_cites = {p["citation"] for p in state.get("policies", [])}
    findings = report.get("key_findings", [])
    invalid, kept = [], []
    for f in findings:
        good = [i for i in f.get("event_ids", []) if i in valid_ids]
        invalid += [i for i in f.get("event_ids", []) if i not in valid_ids]
        if good:
            kept.append({**f, "event_ids": good})
    for a in report.get("recommended_actions", []):
        if a.get("policy_citation") not in valid_cites:
            a["policy_citation"] = None
    report["key_findings"] = kept
    report["citation_check"] = {
        "findings_total": len(findings),
        "findings_valid": len(kept),
        "invalid_event_ids": invalid[:20],
        "actions_with_policy": sum(
            1 for a in report.get("recommended_actions", []) if a.get("policy_citation")
        ),
    }
    return report
