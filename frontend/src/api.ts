import type {
  Alert,
  AuditRow,
  Incident,
  InvestigationDetail,
  InvestigationRow,
  Me,
  Scenario,
  Stats,
} from "./types";

const BASE = import.meta.env.VITE_API_BASE ?? "";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let apiKey = "";
export function setApiKey(key: string) {
  apiKey = key;
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      headers: { "X-API-Key": apiKey, ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, "Backend unreachable");
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const j = await res.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: async () => {
    const r = await fetch(`${BASE}/health`);
    if (!r.ok) throw new ApiError(r.status, "unhealthy");
    return (await r.json()) as { status: string; llm: string };
  },
  me: () => req<Me>("GET", "/api/me"),
  stats: () => req<Stats>("GET", "/api/stats"),
  investigations: () => req<InvestigationRow[]>("GET", "/api/investigations?limit=200"),
  investigation: (id: string) => req<InvestigationDetail>("GET", `/api/investigations/${id}`),
  approvals: () => req<{ investigation_id: string }[]>("GET", "/api/approvals"),
  decide: (id: string, decision: "approve" | "reject", comments: string) =>
    req<{ status: string }>("POST", `/api/investigations/${id}/decision`, { decision, comments }),
  scenarios: () => req<Scenario[]>("GET", "/api/scenarios"),
  submitAlert: (alert: Alert) =>
    req<{ investigation_id: string; status: string; duplicate: boolean }>("POST", "/api/alerts", alert),
  incidents: () => req<Incident[]>("GET", "/api/incidents"),
  audit: () => req<AuditRow[]>("GET", "/api/audit?limit=500"),
};
