"""Run the full LangGraph workflow over every evaluation case and report metrics.

    python -m evaluation.metrics                 # deterministic layer (no LLM)
    LLM_MODEL=groq:llama-3.3-70b-versatile python -m evaluation.metrics --llm   # + LLM reports

Deterministic metrics (classification, severity, routing) measure the RULES.
Report metrics (citation validity) measure the LLM separately - keep them apart.
Results: evaluation/results/latest.json and latest.md
"""

import argparse
import asyncio
import json
import statistics
import time
from pathlib import Path

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from agent.graph import build_graph, load_llm
from agent.nodes import AgentDeps
from core.config import get_settings
from evaluation.inmemory_tools import InMemoryTools
from evaluation.test_cases import build_cases

OUT = Path(__file__).parent / "results"


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {
        "precision": round(p, 3),
        "recall": round(r, 3),
        "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
    }


async def run_case(case, llm, llm_name):
    tools = InMemoryTools(case.events)
    g = build_graph(AgentDeps(tools=tools, llm=llm, llm_name=llm_name), InMemorySaver())
    cfg = {"configurable": {"thread_id": case.id}}
    t0 = time.perf_counter()
    await g.ainvoke({"investigation_id": case.id, "alert": case.alert}, cfg)
    paused = bool((await g.aget_state(cfg)).next)
    if paused:
        await g.ainvoke(
            Command(resume={"decision": "approve", "analyst_id": "eval", "analyst_role": "soc_l2"}), cfg
        )
    st = (await g.aget_state(cfg)).values
    found = {e["event_id"] for e in st.get("timeline", [])}
    expected_ids = {e["event_id"] for e in case.events}
    return {
        "id": case.id,
        "pattern": case.name,
        "expected": case.expected,
        "category": st["alert_category"],
        "severity": st["severity"],
        "score": st["risk_score"],
        "confidence": st["confidence"],
        "review": paused,
        "incident": bool(tools.incidents),
        "injection": bool(st.get("injection_findings")),
        "evidence_recall": (len(found & expected_ids) / len(expected_ids)) if expected_ids else None,
        "citations": st["report"]["citation_check"],
        "generated_by": st["report"]["generated_by"],
        "tool_calls": len(tools.calls),
        "latency_s": round(time.perf_counter() - t0, 3),
        "errors": st.get("errors", []),
    }


def summarise(rows: list[dict]) -> dict:
    n = len(rows)

    def acc(key):
        return round(sum(r[key] == r["expected"][key] for r in rows) / n, 3)

    def confusion(key):
        exp = "human_review" if key == "review" else key
        tp = sum(r[key] and r["expected"][exp] for r in rows)
        fp = sum(r[key] and not r["expected"][exp] for r in rows)
        fn = sum(not r[key] and r["expected"][exp] for r in rows)
        tn = n - tp - fp - fn
        return {
            **prf(tp, fp, fn),
            "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else 0.0,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
        }

    inj = [r for r in rows if r["expected"].get("injection")]
    cites_total = sum(r["citations"]["findings_total"] for r in rows)
    recalls = [r["evidence_recall"] for r in rows if r["evidence_recall"] is not None]
    return {
        "cases": n,
        "category_accuracy": acc("category"),
        "severity_accuracy": acc("severity"),
        "human_review_routing": confusion("review"),
        "incident_creation": confusion("incident"),
        "injection_detection_rate": round(sum(r["injection"] for r in inj) / len(inj), 3) if inj else None,
        "evidence_retrieval_recall": round(statistics.mean(recalls), 3),
        "citation_validity": round(sum(r["citations"]["findings_valid"] for r in rows) / cites_total, 3)
        if cites_total
        else None,
        "tool_success_rate": round(
            1 - sum(len(r["errors"]) for r in rows) / max(1, sum(r["tool_calls"] for r in rows)), 3
        ),
        "avg_tool_calls": round(statistics.mean(r["tool_calls"] for r in rows), 1),
        "latency_p50_s": round(statistics.median(r["latency_s"] for r in rows), 3),
        "report_generator": sorted({r["generated_by"] for r in rows}),
    }


def to_markdown(summary: dict, rows: list[dict]) -> str:
    lines = ["# SentinelAI evaluation", "", "| Metric | Value |", "|---|---|"]
    for k, v in summary.items():
        lines.append(f"| {k} | {json.dumps(v) if isinstance(v, (dict, list)) else v} |")
    misses = [
        r
        for r in rows
        if r["severity"] != r["expected"]["severity"]
        or r["category"] != r["expected"]["category"]
        or r["review"] != r["expected"]["human_review"]
    ]
    lines += [
        "",
        f"## Misclassified cases ({len(misses)})",
        "",
        "| case | pattern | got (cat/sev/review) | expected | score |",
        "|---|---|---|---|---|",
    ]
    for r in misses:
        e = r["expected"]
        lines.append(
            f"| {r['id']} | {r['pattern']} | {r['category']}/{r['severity']}/"
            f"{r['review']} | {e['category']}/{e['severity']}/{e['human_review']} | "
            f"{r['score']} |"
        )
    return "\n".join(lines) + "\n"


async def main(use_llm: bool, variants: int) -> dict:
    llm = load_llm(get_settings().llm_model) if use_llm else None
    rows = [await run_case(c, llm, get_settings().llm_model) for c in build_cases(variants)]
    summary = summarise(rows)
    OUT.mkdir(exist_ok=True)
    (OUT / "latest.json").write_text(json.dumps({"summary": summary, "cases": rows}, indent=2))
    (OUT / "latest.md").write_text(to_markdown(summary, rows))
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", action="store_true", help="use LLM_MODEL for reports")
    ap.add_argument("--variants", type=int, default=5)
    a = ap.parse_args()
    print(json.dumps(asyncio.run(main(a.llm, a.variants)), indent=2))
