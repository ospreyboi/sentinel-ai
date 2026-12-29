import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";

// ------------------------------------------------------------------ polling
export function usePoll<T>(fn: () => Promise<T>, intervalMs: number, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;

  const load = useCallback(async () => {
    try {
      setData(await fnRef.current());
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, String(e)));
    }
  }, []);

  // Reset only when what we fetch changes, not when the poll speed changes.
  useEffect(() => {
    setData(null);
    setError(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => {
    load();
    const t = window.setInterval(() => {
      if (document.visibilityState === "visible") load();
    }, intervalMs);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intervalMs, load, ...deps]);

  return { data, error, reload: load };
}

// ------------------------------------------------------------------ keyboard
export function useHotkeys(map: Record<string, (e: KeyboardEvent) => void>, enabled = true) {
  const ref = useRef(map);
  ref.current = map;
  useEffect(() => {
    if (!enabled) return;
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement;
      const typing = el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (typing && e.key !== "Escape") return;
      const handler = ref.current[e.key];
      if (handler) {
        e.preventDefault();
        handler(e);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [enabled]);
}

// ------------------------------------------------------------------ hash router
export interface Route {
  page: "overview" | "queue" | "incidents" | "audit";
  params: URLSearchParams;
}

function parse(): Route {
  const [path, query] = window.location.hash.replace(/^#\/?/, "").split("?");
  const page = (["overview", "queue", "incidents", "audit"].includes(path) ? path : "overview") as Route["page"];
  return { page, params: new URLSearchParams(query ?? "") };
}

export function useRoute(): [Route, (page: Route["page"], params?: Record<string, string>) => void] {
  const [route, setRoute] = useState(parse);
  useEffect(() => {
    const on = () => setRoute(parse());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const go = useCallback((page: Route["page"], params: Record<string, string> = {}) => {
    const q = new URLSearchParams(params).toString();
    window.location.hash = `/${page}${q ? `?${q}` : ""}`;
  }, []);
  return [route, go];
}

// ------------------------------------------------------------------ formatting
export const fmtTime = (iso?: string | null) =>
  iso ? new Date(iso).toISOString().slice(11, 19) : "—";

export const fmtDateTime = (iso?: string | null) =>
  iso ? `${new Date(iso).toISOString().slice(0, 10)} ${fmtTime(iso)} UTC` : "—";

export function fmtAgo(iso?: string | null, now = Date.now()) {
  if (!iso) return "—";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export const pct = (v?: number | null) => (v == null ? "—" : `${Math.round(v * 100)}%`);

export const sentence = (s?: string | null) =>
  s ? (s.charAt(0).toUpperCase() + s.slice(1)).replace(/_/g, " ") : "—";

export const STATUS_LABEL: Record<string, string> = {
  queued: "Queued",
  running: "Investigating",
  resuming: "Resuming",
  awaiting_approval: "Awaiting decision",
  approved: "Approved",
  rejected: "Rejected",
  closed_benign: "Closed as benign",
  failed: "Failed",
};

export const LIVE_STATUSES = new Set(["queued", "running", "resuming"]);

export const INDICATOR_LABEL: Record<string, string> = {
  multiple_failed_logins: "Repeated failed logins",
  success_after_failures: "Success after failures",
  unusual_location: "Unusual location",
  suspicious_ip_reputation: "Threat-intel match",
  new_device: "New device",
  related_endpoint_alert: "Endpoint alert",
  password_spray_source: "Password spray source",
  web_attack_signature: "Web attack signature",
  request_burst: "Request burst",
};

export const ROLE_LABEL: Record<string, string> = {
  admin: "Admin",
  analyst: "Analyst",
  viewer: "Viewer",
  ai_agent: "AI agent",
  analyst_console: "Console service",
  // older audit rows (before Milestone 1)
  soc_l1: "L1 analyst",
  soc_l2: "L2 analyst",
  soc_manager: "SOC manager",
};

export const can = (me: { permissions: string[] } | null | undefined, permission: string) =>
  !!me && me.permissions.includes(permission);

export const STEP_LABEL: Record<string, string> = {
  ingest_alert: "Validate alert",
  classify_alert: "Classify",
  collect_evidence: "Collect evidence",
  expand_search: "Widen search window",
  correlate_events: "Correlate events",
  assess_risk: "Score risk",
  retrieve_policies: "Retrieve policy",
  generate_report: "Write report",
  create_incident_draft: "Draft incident",
  human_review: "Analyst decision",
  finalize: "Close workflow",
};
