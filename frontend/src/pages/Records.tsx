import { Lock } from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import { api } from "../api";
import { Empty, Panel, SeverityLabel } from "../components/bits";
import { useSession } from "../context";
import { fmtDateTime, ROLE_LABEL, sentence, usePoll } from "../lib";

export function Incidents() {
  const { data, error } = usePoll(api.incidents, 8000);
  return (
    <div className="page enter">
      <header className="page-head">
        <div>
          <h1 className="page-title">Incidents</h1>
          <p className="page-sub">Drafted by the agent, confirmed or dismissed by an analyst</p>
        </div>
      </header>
      <Panel>
        {error ? (
          <p className="form-error">{error.message}</p>
        ) : !data ? (
          <p className="muted">Loading</p>
        ) : data.length === 0 ? (
          <Empty title="No incidents">Incidents appear when a finding needs human review.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Title</th><th>Severity</th><th>Status</th><th className="num">Score</th><th className="num">Confidence</th><th>Created by</th><th>Created</th></tr>
              </thead>
              <tbody>
                {data.map((i) => (
                  <tr key={i.incident_id}>
                    <td>{i.title.replace(/^\[[A-Z]+\]\s*/, "")}</td>
                    <td><SeverityLabel severity={i.severity} /></td>
                    <td><span className={`pill-text inc-${i.status}`}>{sentence(i.status)}</span></td>
                    <td className="num mono">{i.risk_score ?? "—"}</td>
                    <td className="num mono">{i.confidence != null ? `${Math.round(i.confidence * 100)}%` : "—"}</td>
                    <td className="mono muted">{i.created_by}</td>
                    <td className="mono muted">{fmtDateTime(i.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

type AuditFilter = "all" | "tools" | "analyst" | "denied";

export function Audit() {
  const { me } = useSession();
  const { data, error } = usePoll(api.audit, 6000);
  const [filter, setFilter] = useState<AuditFilter>("all");
  const [open, setOpen] = useState<number | null>(null);

  const rows = useMemo(
    () =>
      (data ?? []).filter((r) =>
        filter === "tools" ? r.action.startsWith("tool:")
          : filter === "analyst" ? r.actor.startsWith("analyst:")
          : filter === "denied" ? !r.success
          : true,
      ),
    [data, filter],
  );
  const tools = (data ?? []).filter((r) => r.action.startsWith("tool:"));
  const avgLatency = tools.length ? tools.reduce((a, r) => a + (r.latency_ms ?? 0), 0) / tools.length : 0;

  if (error?.status === 403)
    return (
      <div className="page enter">
        <header className="page-head"><div><h1 className="page-title">Audit log</h1></div></header>
        <Panel>
          <div className="locked">
            <Lock size={18} strokeWidth={1.5} />
            <div>
              <p className="empty-title">Restricted to SOC managers</p>
              <p className="empty-body">
                You are signed in as {me ? (ROLE_LABEL[me.role] ?? me.role) : "an analyst"}. The backend returned 403, and this
                denied request has itself been recorded. Switch to Anita · SOC manager in the sidebar to view the log.
              </p>
            </div>
          </div>
        </Panel>
      </div>
    );

  return (
    <div className="page enter">
      <header className="page-head">
        <div>
          <h1 className="page-title">Audit log</h1>
          <p className="page-sub">Append-only. A database trigger rejects any edit or deletion</p>
        </div>
      </header>
      <div className="stats stats-3">
        <div className="stat"><span className="stat-label">MCP tool calls</span><span className="stat-num">{tools.length}</span><span className="stat-note">Each checked against the caller's role</span></div>
        <div className="stat"><span className="stat-label">Denied or failed</span><span className="stat-num">{(data ?? []).filter((r) => !r.success).length}</span><span className="stat-note">Permission refusals and tool errors</span></div>
        <div className="stat"><span className="stat-label">Average tool latency</span><span className="stat-num">{avgLatency.toFixed(1)}<small> ms</small></span><span className="stat-note">Across the last {data?.length ?? 0} records</span></div>
      </div>
      <Panel
        actions={
          <div className="segmented">
            {([["all", "All"], ["tools", "Tool calls"], ["analyst", "Analyst actions"], ["denied", "Denied"]] as [AuditFilter, string][]).map(([f, l]) => (
              <button key={f} className={filter === f ? "is-active" : ""} onClick={() => setFilter(f)}>{l}</button>
            ))}
          </div>
        }
        title="Records"
        meta={`${rows.length} shown · newest first · click a row for details`}
      >
        {!data ? <p className="muted">Loading</p> : (
          <div className="table-wrap">
            <table className="table table-click">
              <thead>
                <tr><th>Time (UTC)</th><th>Actor</th><th>Role</th><th>Action</th><th>Target</th><th>Result</th><th className="num">Latency</th></tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <Fragment key={r.id}>
                    <tr onClick={() => setOpen(open === r.id ? null : r.id)} className={open === r.id ? "is-open" : ""}>
                      <td className="mono muted">{fmtDateTime(r.at).slice(0, 19)}</td>
                      <td className="mono">{r.actor}</td>
                      <td>{r.role ? (ROLE_LABEL[r.role] ?? r.role.replace("_", " ")) : "—"}</td>
                      <td className="mono">{r.action}</td>
                      <td className="mono muted">{r.target ? r.target.slice(0, 18) : "—"}</td>
                      <td>{r.success ? <span className="ok-text">Allowed</span> : <span className="bad-text">Denied</span>}</td>
                      <td className="num mono muted">{r.latency_ms != null ? `${r.latency_ms.toFixed(1)} ms` : "—"}</td>
                    </tr>
                    {open === r.id && (
                      <tr className="row-detail"><td colSpan={7}><pre className="code">{JSON.stringify(r.details, null, 2)}</pre></td></tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
