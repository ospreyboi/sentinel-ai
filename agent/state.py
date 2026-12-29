"""Shared LangGraph state. Each node reads what it needs and returns a partial update.

Fields annotated with `operator.add` are APPEND-only: nodes return new items and
LangGraph concatenates them (used for the audit-style trace and error list).
"""

import operator
from typing import Annotated, Any, TypedDict

from pydantic import BaseModel, Field


class Alert(BaseModel):
    """Validated inbound alert (schema enforced before anything else runs)."""

    alert_id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    alert_type: str = Field(max_length=50)
    timestamp: str
    description: str = Field(default="", max_length=4000)
    user_id: str | None = Field(default=None, max_length=50)
    source_ip: str | None = Field(default=None, max_length=64)
    endpoint_id: str | None = Field(default=None, max_length=50)
    source_system: str = "api"


class InvestigationState(TypedDict, total=False):
    # input
    investigation_id: str
    tenant: str  # organization slug, set by the backend from the authenticated context
    alert: dict[str, Any]
    # classification
    alert_category: str
    initial_severity: str
    entities: dict[str, Any]
    # evidence (raw tool outputs)
    evidence: dict[str, Any]
    evidence_attempts: int
    lookback_hours: int
    # analysis
    timeline: list[dict]
    injection_findings: list[dict]
    risk_score: int
    severity: str
    confidence: float
    score_breakdown: list[dict]
    needs_review: bool
    review_reasons: list[str]
    # knowledge + output
    policies: list[dict]
    report: dict[str, Any]
    incident: dict[str, Any] | None
    analyst_decision: dict[str, Any] | None
    status: str
    # append-only logs
    trace: Annotated[list[dict], operator.add]
    errors: Annotated[list[str], operator.add]
