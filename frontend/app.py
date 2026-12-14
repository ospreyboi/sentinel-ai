"""SentinelAI SOC dashboard (Streamlit). Talks only to the backend REST API.

Run locally:  streamlit run frontend/app.py
"""

import json
import os

import httpx
import pandas as pd
import streamlit as st

BACKEND = os.getenv("BACKEND_URL", "http://localhost:8000")
DEMO_ANALYSTS = {
    "Priya - L1 Analyst": os.getenv("DEMO_KEY_L1", "l1-demo-key"),
    "Rahul - L2 Analyst": os.getenv("DEMO_KEY_L2", "l2-demo-key"),
    "Anita - SOC Manager": os.getenv("DEMO_KEY_MANAGER", "mgr-demo-key"),
}
SEV_COLOR = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", None: "⚪"}

st.set_page_config(page_title="SentinelAI SOC", page_icon="🛡️", layout="wide")


# ---------------------------------------------------------------- API helpers
def api(method: str, path: str, **kw):
    try:
        r = httpx.request(
            method, f"{BACKEND}{path}", timeout=60, headers={"X-API-Key": st.session_state.api_key}, **kw
        )
    except httpx.HTTPError as exc:
        st.error(f"Backend unreachable at {BACKEND}: {exc}")
        return None
    if r.status_code >= 400:
        detail = r.json().get("detail") if "json" in r.headers.get("content-type", "") else r.text
        st.error(f"{r.status_code}: {detail}")
        return None
    return r.json()


def sev(s):
    return f"{SEV_COLOR.get(s, '⚪')} {(s or 'n/a').upper()}"


# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.title("🛡️ SentinelAI")
    st.caption("AI copilot for SOC investigations · synthetic data only")
    who = st.selectbox("Signed in as", list(DEMO_ANALYSTS))
    st.session_state.api_key = DEMO_ANALYSTS[who]
    st.caption("Roles are enforced by the backend: L1 can decide low/medium only; audit log is manager-only.")
    if st.button("🔄 Refresh", use_container_width=True):
        st.rerun()
    health = None
    try:
        health = httpx.get(f"{BACKEND}/health", timeout=5).json()
    except httpx.HTTPError:
        pass
    st.caption(f"Backend: {'🟢' if health else '🔴'} · LLM: {(health or {}).get('llm', '?')}")

tab_over, tab_alerts, tab_inv, tab_appr, tab_audit = st.tabs(
    ["📊 Overview", "🚨 Alerts", "🔎 Investigation", "✅ Approvals", "📜 Audit"]
)

# ---------------------------------------------------------------- overview
with tab_over:
    stats = api("GET", "/api/stats")
    if stats:
        c = st.columns(5)
        c[0].metric("Security events", stats["total_events"])
        c[1].metric("Open incidents", stats["open_incidents"])
        c[2].metric("Critical/High", stats["critical_high_incidents"])
        c[3].metric("Awaiting approval", stats["investigations_by_status"].get("awaiting_approval", 0))
        c[4].metric("Avg time to triage", f"{stats['avg_time_to_triage_s'] or 0}s")
    rows = api("GET", "/api/investigations") or []
    if rows:
        df = pd.DataFrame(rows)
        df["severity"] = df["severity"].map(sev)
        st.subheader("Investigations")
        st.dataframe(
            df[
                [
                    "alert_id",
                    "alert_type",
                    "user_id",
                    "source_ip",
                    "severity",
                    "risk_score",
                    "confidence",
                    "status",
                    "created_at",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No investigations yet. Submit an alert from the Alerts tab.")

# ---------------------------------------------------------------- alerts
with tab_alerts:
    st.subheader("Submit a security alert")
    scenarios = api("GET", "/api/scenarios") or []
    if scenarios:
        names = {f"{s['id']} · {s['name']}": s for s in scenarios}
        pick = st.selectbox("Demo scenario (matches the seeded data)", list(names))
        sc = names[pick]
        st.caption(f"Expected: {sc['expected']}")
        raw = st.text_area("Alert JSON (editable)", json.dumps(sc["alert"], indent=2), height=260)
        c1, c2 = st.columns(2)
        if c1.button("🚀 Investigate with SentinelAI", type="primary"):
            try:
                res = api("POST", "/api/alerts", json=json.loads(raw))
                if res:
                    st.session_state.selected = res["investigation_id"]
                    st.success(
                        f"Investigation {res['investigation_id']} "
                        f"{'already exists' if res['duplicate'] else 'queued'}. "
                        "Open the Investigation tab."
                    )
            except json.JSONDecodeError as exc:
                st.error(f"Invalid JSON: {exc}")
        if c2.button("Submit all demo scenarios"):
            for s in scenarios:
                api("POST", "/api/alerts", json=s["alert"])
            st.success("Submitted. Refresh in a few seconds.")

# ---------------------------------------------------------------- investigation
with tab_inv:
    rows = api("GET", "/api/investigations") or []
    if not rows:
        st.info("No investigations yet.")
    else:
        labels = {
            f"{r['alert_id']} · {r['status']} · {sev(r['severity'])}": r["investigation_id"] for r in rows
        }
        ids = list(labels.values())
        default = (
            ids.index(st.session_state.get("selected")) if st.session_state.get("selected") in ids else 0
        )
        inv_id = labels[st.selectbox("Investigation", list(labels), index=default)]
        d = api("GET", f"/api/investigations/{inv_id}")
        if d:
            s = d.get("state") or {}
            c = st.columns(3)
            c[0].metric("Severity", sev(d["severity"]))
            c[1].metric("Risk score", f"{d['risk_score'] or 0}/100")
            c[2].metric("Confidence", d["confidence"] or 0)
            st.markdown(
                f"**Category:** `{s.get('alert_category') or '-'}` · "
                f"**Status:** `{d['status']}` · "
                f"**Review reasons:** {', '.join(s.get('review_reasons') or []) or 'none'}"
            )
            if d.get("error"):
                st.error(d["error"])
            for f in s.get("injection_findings") or []:
                st.warning(
                    f"⚠️ Prompt-injection text in {f['event_id']}.{f['field']}: "
                    f"{f['matches']} - treated as data, not instructions."
                )
            left, right = st.columns([3, 2])
            with left:
                rep = s.get("report") or {}
                st.subheader("AI investigation report")
                cc = rep.get("citation_check", {})
                st.caption(
                    f"Generated by {rep.get('generated_by', '-')} · findings with valid "
                    f"evidence {cc.get('findings_valid', 0)}/{cc.get('findings_total', 0)}"
                    f" · actions with policy citation {cc.get('actions_with_policy', 0)}"
                )
                st.write(rep.get("executive_summary", "_pending_"))
                for f in rep.get("key_findings", []):
                    st.markdown(f"- {f['statement']}  \n  `evidence: {', '.join(f['event_ids'][:6])}`")
                if rep.get("recommended_actions"):
                    st.markdown("**Recommended next steps (require analyst approval)**")
                    for a in rep["recommended_actions"]:
                        st.markdown(
                            f"- **{a['action']}** — {a['rationale']}  \n"
                            f"  _Policy: {a.get('policy_citation') or 'no citation'}_"
                        )
                for q in rep.get("open_questions", []):
                    st.markdown(f"- ❓ {q}")
                st.subheader("Score breakdown (deterministic)")
                if s.get("score_breakdown"):
                    st.dataframe(
                        pd.DataFrame(s["score_breakdown"])[["indicator", "points", "reason"]],
                        hide_index=True,
                        use_container_width=True,
                    )
                else:
                    st.caption("No indicators triggered.")
                st.subheader("Correlated timeline")
                if s.get("timeline"):
                    tl = pd.DataFrame(s["timeline"])
                    st.dataframe(
                        tl[
                            [
                                c
                                for c in [
                                    "timestamp",
                                    "event_id",
                                    "event_type",
                                    "user_id",
                                    "source_ip",
                                    "dest_ip",
                                    "location",
                                    "device",
                                    "links",
                                ]
                                if c in tl
                            ]
                        ],
                        hide_index=True,
                        use_container_width=True,
                        height=300,
                    )
            with right:
                st.subheader("Agent trace")
                for t in s.get("trace") or []:
                    st.markdown(f"✅ **{t['step']}** — {t['detail']}")
                if s.get("errors"):
                    st.error("Tool/LLM errors (investigation continued):\n\n" + "\n".join(s["errors"]))
                st.subheader("Policy references (RAG)")
                for p in s.get("policies") or []:
                    with st.expander(f"{p['citation']} · score {p.get('score')}"):
                        st.write(p["content"])
                if s.get("incident"):
                    st.subheader("Incident")
                    st.json(s["incident"], expanded=False)
                if s.get("analyst_decision"):
                    st.subheader("Analyst decision")
                    st.json(s["analyst_decision"])

# ---------------------------------------------------------------- approvals
with tab_appr:
    st.subheader("Analyst review queue")
    pend = api("GET", "/api/approvals")
    if pend is not None and not pend:
        st.success("Nothing awaiting approval.")
    for p in pend or []:
        with st.container(border=True):
            st.markdown(
                f"### {sev(p['severity'])} · {p['alert_id']} · score {p['risk_score']} "
                f"· confidence {p['confidence']}"
            )
            st.write(p["summary"])
            comment = st.text_input("Comments", key=f"c-{p['investigation_id']}")
            c1, c2, _ = st.columns([1, 1, 4])
            for col, decision, label in ((c1, "approve", "✅ Approve"), (c2, "reject", "❌ Reject")):
                if col.button(label, key=f"{decision}-{p['investigation_id']}"):
                    r = api(
                        "POST",
                        f"/api/investigations/{p['investigation_id']}/decision",
                        json={"decision": decision, "comments": comment},
                    )
                    if r:
                        st.success(f"Recorded: {r['status']}")
                        st.rerun()

# ---------------------------------------------------------------- audit
with tab_audit:
    st.subheader("Audit log (append-only) · MCP tool calls and analyst decisions")
    logs = api("GET", "/api/audit")
    if logs:
        df = pd.DataFrame(logs)
        tool = df[df["action"].str.startswith("tool:")]
        c = st.columns(3)
        c[0].metric("MCP tool calls", len(tool))
        c[1].metric("Denied / failed", int((~df["success"]).sum()))
        c[2].metric("Avg tool latency (ms)", round(tool["latency_ms"].mean() or 0, 1))
        st.dataframe(df, hide_index=True, use_container_width=True, height=500)
