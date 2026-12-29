// Shapes returned by the FastAPI backend (backend/api/*).

export type Severity = "low" | "medium" | "high" | "critical";

export type Role = "admin" | "analyst" | "viewer";

export interface Me {
  id: string;
  email: string;
  full_name: string | null;
  organization: { id: string; name: string; slug: string };
  role: Role;
  permissions: string[];
  can_approve_severities: string[];
  memberships: { organization_id: string; organization_name: string; slug: string; role: Role }[];
}

export interface AuthOptions {
  demo_mode: boolean;
  demo_password?: string | null;
  demo_accounts?: { email: string; role: Role; label?: string }[];
}

export interface Alert {
  alert_id: string;
  alert_type: string;
  timestamp: string;
  description: string;
  user_id: string | null;
  source_ip: string | null;
  endpoint_id: string | null;
  source_system: string;
}

export interface InvestigationRow {
  investigation_id: string;
  alert_id: string;
  alert_type: string | null;
  user_id: string | null;
  source_ip: string | null;
  status: string;
  severity: Severity | null;
  risk_score: number | null;
  confidence: number | null;
  incident_id: string | null;
  category: string | null;
  created_at: string | null;
  updated_at: string | null;
  error: string | null;
}

export interface SecEvent {
  event_id: string;
  timestamp: string;
  source: string;
  event_type: string;
  user_id?: string | null;
  source_ip?: string | null;
  dest_ip?: string | null;
  dest_port?: number | null;
  endpoint_id?: string | null;
  location?: string | null;
  device?: string | null;
  status?: string | null;
  severity?: string | null;
  message?: string | null;
  links?: string[];
}

export interface Indicator {
  indicator: string;
  points: number;
  reason: string;
  event_ids: string[];
}

export interface TraceStep {
  step: string;
  detail: string;
  at: string;
}

export interface Policy {
  content: string;
  document_id: string;
  title: string;
  version: string;
  section: string;
  chunk_index: number;
  score: number;
  citation: string;
}

export interface Report {
  generated_by: string;
  executive_summary: string;
  key_findings: { statement: string; event_ids: string[] }[];
  recommended_actions: { action: string; rationale: string; policy_citation: string | null }[];
  open_questions: string[];
  citation_check: {
    findings_total: number;
    findings_valid: number;
    invalid_event_ids: string[];
    actions_with_policy: number;
  };
}

export interface InvestigationState {
  alert_category?: string;
  severity?: Severity;
  risk_score?: number;
  confidence?: number;
  score_breakdown?: Indicator[];
  review_reasons?: string[];
  needs_review?: boolean;
  timeline?: SecEvent[];
  injection_findings?: { event_id: string; field: string; matches: string[] }[];
  policies?: Policy[];
  report?: Report;
  incident?: { incident_id: string; status: string; title: string; created?: boolean } | null;
  analyst_decision?: { decision: string; analyst_id: string; analyst_role: string; comments?: string } | null;
  status?: string;
  trace?: TraceStep[];
  errors?: string[];
  lookback_hours?: number;
  evidence_attempts?: number;
}

export interface InvestigationDetail extends InvestigationRow {
  alert: Alert;
  state: InvestigationState;
  pending_approval: unknown[];
}

export interface Scenario {
  id: string;
  name: string;
  alert: Alert;
  expected: { category?: string; severity?: Severity; human_review?: boolean; incident?: boolean };
}

export interface Stats {
  total_events: number;
  open_incidents: number;
  critical_high_incidents: number;
  investigations_by_status: Record<string, number>;
  avg_time_to_triage_s: number | null;
}

export interface Incident {
  incident_id: string;
  title: string;
  severity: Severity;
  status: string;
  risk_score: number | null;
  confidence: number | null;
  created_by: string;
  created_at: string;
}

export interface AuditRow {
  id: number;
  at: string;
  actor: string;
  role: string | null;
  action: string;
  target: string | null;
  success: boolean;
  latency_ms: number | null;
  details: Record<string, unknown> | null;
}
