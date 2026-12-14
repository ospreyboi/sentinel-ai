"""The investigation workflow as an explicit LangGraph StateGraph.

    START -> ingest_alert -> classify_alert -> collect_evidence
    collect_evidence --(no events & attempts<3)--> expand_search -> collect_evidence   (loop)
    collect_evidence --(else)--> correlate_events -> assess_risk
    assess_risk --(needs review)--> retrieve_policies -> generate_report
    assess_risk --(benign)--------> generate_report
    generate_report --(needs review)--> create_incident_draft -> human_review -> finalize
    generate_report --(benign)--------> finalize -> END

`human_review` calls interrupt(): the run pauses, state is checkpointed (Postgres in prod),
and it resumes when the backend sends Command(resume={...}) after server-side role checks.
"""

from langgraph.graph import END, START, StateGraph
from langgraph.types import Checkpointer

from agent.nodes import (
    AgentDeps,
    make_nodes,
    route_after_evidence,
    route_after_report,
    route_after_risk,
)
from agent.state import InvestigationState


def build_graph(deps: AgentDeps, checkpointer: Checkpointer = None):
    n = make_nodes(deps)
    g = StateGraph(InvestigationState)
    for name, fn in n.items():
        g.add_node(name, fn)

    g.add_edge(START, "ingest_alert")
    g.add_edge("ingest_alert", "classify_alert")
    g.add_edge("classify_alert", "collect_evidence")
    g.add_conditional_edges("collect_evidence", route_after_evidence, ["expand_search", "correlate_events"])
    g.add_edge("expand_search", "collect_evidence")
    g.add_edge("correlate_events", "assess_risk")
    g.add_conditional_edges("assess_risk", route_after_risk, ["retrieve_policies", "generate_report"])
    g.add_edge("retrieve_policies", "generate_report")
    g.add_conditional_edges("generate_report", route_after_report, ["create_incident_draft", "finalize"])
    g.add_edge("create_incident_draft", "human_review")
    g.add_edge("human_review", "finalize")
    g.add_edge("finalize", END)
    return g.compile(checkpointer=checkpointer)


def load_llm(model: str):
    """'provider:model' -> chat model via LangChain's init_chat_model, or None if unset."""
    if not model:
        return None
    from langchain.chat_models import init_chat_model

    return init_chat_model(model, temperature=0)
