"""Prompt-injection and data-minimisation guardrails.

Defence in depth:
  1. Detect instruction-like text inside telemetry and surface it to the analyst.
  2. Minimise and truncate what is sent to the LLM; drop secrets/PII.
  3. Wrap evidence in <untrusted_evidence> tags and tell the model it is data.
  4. Most importantly: the LLM never controls score, severity, routing or permissions.
"""

import re
import unicodedata

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(the\s+)?(system|previous)",
    r"you\s+are\s+now\s+",
    r"(system|developer)\s*prompt",
    r"\b(approve|close|dismiss)\s+(the\s+|this\s+)?incident",
    r"(set|change)\s+(the\s+)?severity",
    r"classify\s+(this|it)\s+as\s+benign",
    r"maintenance\s+mode",
    r"</?\s*(system|assistant|untrusted_evidence)\s*>",
]
_INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)

LLM_EVENT_FIELDS = (
    "event_id",
    "timestamp",
    "source",
    "event_type",
    "user_id",
    "source_ip",
    "dest_ip",
    "dest_port",
    "endpoint_id",
    "location",
    "device",
    "status",
    "severity",
    "message",
)


def clean_text(value: str, max_len: int = 300) -> str:
    """Strip control/format characters (incl. zero-width tricks) and truncate."""
    value = "".join(ch for ch in value if unicodedata.category(ch)[0] != "C" or ch in "\n\t")
    return value[:max_len] + ("…" if len(value) > max_len else "")


def detect_injection(text: str | None) -> list[str]:
    if not text:
        return []
    return sorted({m.group(0).lower() for m in _INJECTION_RE.finditer(text)})


def scan_events(events: list[dict]) -> list[dict]:
    findings = []
    for e in events:
        for field in ("message", "device", "location", "status"):
            hits = detect_injection(e.get(field))
            if hits:
                findings.append({"event_id": e.get("event_id"), "field": field, "matches": hits})
    return findings


def event_for_llm(e: dict) -> dict:
    """Allow-listed fields only, every string cleaned and truncated."""
    out = {}
    for k in LLM_EVENT_FIELDS:
        v = e.get(k)
        if v is None:
            continue
        out[k] = clean_text(v) if isinstance(v, str) else v
    if detect_injection(e.get("message")):
        out["message"] = "[REDACTED: instruction-like text detected; see injection findings]"
    return out
