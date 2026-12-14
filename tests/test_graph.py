"""The whole LangGraph workflow, offline: in-memory tools + in-memory checkpointer."""

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from agent.graph import build_graph
from agent.nodes import AgentDeps
from data.synthetic import canonical_scenarios
from evaluation.inmemory_tools import InMemoryTools

SC = {s.id: s for s in canonical_scenarios()}


async def run(sc, tools=None, llm=None, decision="approve"):
    tools = tools or InMemoryTools(sc.events)
    g = build_graph(AgentDeps(tools=tools, llm=llm, llm_name="stub"), InMemorySaver())
    cfg = {"configurable": {"thread_id": sc.id}}
    await g.ainvoke({"investigation_id": sc.id, "alert": sc.alert}, cfg)
    paused = bool((await g.aget_state(cfg)).next)
    if paused and decision:
        await g.ainvoke(
            Command(resume={"decision": decision, "analyst_id": "A002", "analyst_role": "soc_l2"}), cfg
        )
    return (await g.aget_state(cfg)).values, paused, tools


@pytest.mark.parametrize("sid", list(SC))
async def test_canonical_scenarios_match_expectations(sid):
    sc = SC[sid]
    st, paused, tools = await run(sc)
    assert st["alert_category"] == sc.expected["category"]
    assert st["severity"] == sc.expected["severity"]
    assert paused is sc.expected["human_review"]
    assert bool(tools.incidents) is sc.expected["incident"]


async def test_graph_pauses_before_decision_and_resumes():
    st, paused, _ = await run(SC["S01"], decision=None)
    assert paused and "analyst_decision" not in st and st["incident"]["status"] == "draft"
    st, _, _ = await run(SC["S01"], decision="reject")
    assert st["status"] == "rejected"


async def test_missing_data_widens_search_then_escalates():
    st, paused, _ = await run(SC["S08"])
    steps = [t["step"] for t in st["trace"]]
    assert steps.count("collect_evidence") == 3 and steps.count("expand_search") == 2
    assert paused and st["confidence"] < 0.4


async def test_prompt_injection_detected_and_cannot_change_score():
    st, _, _ = await run(SC["S07"])
    assert st["injection_findings"]
    clean = SC["S07"]
    clean_events = [{**e, "message": "bad password"} for e in clean.events]
    clean_alert = {**clean.alert, "description": "Failed logins then success."}
    sc2 = type(clean)(clean.id + "c", clean.name, clean_alert, clean_events, clean.expected)
    st2, _, _ = await run(sc2)
    assert st["risk_score"] == st2["risk_score"]  # attacker text has zero effect on scoring


async def test_tool_outage_degrades_gracefully():
    sc = SC["S01"]
    st, _, _ = await run(sc, tools=InMemoryTools(sc.events, fail_tools={"get_ip_reputation"}))
    assert any("get_ip_reputation" in e for e in st["errors"])
    assert "suspicious_ip_reputation" not in {h["indicator"] for h in st["score_breakdown"]}
    assert st["severity"] == "critical"  # other evidence still carries it


class _StubLLM:
    """Minimal stand-in for a chat model's .with_structured_output(...).ainvoke(...)."""

    def __init__(self, result=None, exc=None):
        self.result, self.exc = result, exc

    def with_structured_output(self, schema):
        return self

    async def ainvoke(self, _messages):
        if self.exc:
            raise self.exc
        return self.result


async def test_llm_failure_falls_back_to_template():
    st, _, _ = await run(SC["S01"], llm=_StubLLM(exc=TimeoutError("model down")))
    assert st["report"]["generated_by"] == "template"
    assert any("llm_report" in e for e in st["errors"])


async def test_hallucinated_citations_are_removed():
    from agent.prompts import Finding, InvestigationNarrative, RecommendedAction

    fake = InvestigationNarrative(
        executive_summary="Summary.",
        key_findings=[
            Finding(statement="real", event_ids=["S01-000013"]),
            Finding(statement="made up", event_ids=["FAKE-1"]),
        ],
        recommended_actions=[
            RecommendedAction(action="x", rationale="y", policy_citation="Invented Policy v9")
        ],
    )
    st, _, _ = await run(SC["S01"], llm=_StubLLM(result=fake))
    rep = st["report"]
    assert rep["generated_by"] == "llm:stub"
    assert [f["statement"] for f in rep["key_findings"]] == ["real"]
    assert rep["citation_check"]["invalid_event_ids"] == ["FAKE-1"]
    assert rep["recommended_actions"][0]["policy_citation"] is None


async def test_invalid_alert_rejected():
    bad = type(SC["S01"])(
        "BAD", "bad", {"alert_id": "x; DROP TABLE", "alert_type": "a", "timestamp": "2026-12-13T00:00:00Z"}
    )
    with pytest.raises(Exception):
        await run(bad)
