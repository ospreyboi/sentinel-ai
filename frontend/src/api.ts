import type {
  Alert,
  AuthOptions,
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

// Sign-in uses two cookies set by the API:
//   sentinel_session  HttpOnly: this code can never read it; the browser just sends it
//   sentinel_csrf     readable: echoed in X-CSRF-Token on POSTs, which a forged
//                     cross-site form cannot do (it cannot read our cookies)
// The UI hides buttons a role cannot use, but that is only cosmetic: the server decides.
function csrfToken(): string {
  const m = document.cookie.match(/(?:^|;\s*)sentinel_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

let onUnauthorized: () => void = () => {};
/** Called when any request comes back 401 (session expired, revoked or signed out elsewhere). */
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

async function req<T>(method: string, path: string, body?: unknown, quiet401 = false): Promise<T> {
  let res: Response;
  const headers: Record<string, string> = body ? { "Content-Type": "application/json" } : {};
  if (method !== "GET") headers["X-CSRF-Token"] = csrfToken();
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      headers,
      credentials: "include",
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, "Backend unreachable");
  }
  if (res.status === 401 && !quiet401) onUnauthorized();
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
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const api = {
  health: async () => {
    const r = await fetch(`${BASE}/health`);
    if (!r.ok) throw new ApiError(r.status, "unhealthy");
    return (await r.json()) as { status: string; llm: string };
  },
  me: () => req<Me>("GET", "/api/auth/me", undefined, true),
  authOptions: () => req<AuthOptions>("GET", "/api/auth/options", undefined, true),
  login: (email: string, password: string) => req<Me>("POST", "/api/auth/login", { email, password }, true),
  logout: () => req<void>("POST", "/api/auth/logout"),
  logoutAll: () => req<void>("POST", "/api/auth/logout-all"),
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
