import { ArrowRight } from "lucide-react";
import { Empty, Panel, SeverityLabel, StatusText } from "../components/bits";
import { useSession } from "../context";
import { fmtAgo, sentence } from "../lib";
import type { InvestigationRow, Severity, Stats } from "../types";

const SEVS: Severity[] = ["critical", "high", "medium", "low"];

export function Overview({
  stats,
  rows,
  onOpen,
}: {
  stats: Stats | null;
  rows: InvestigationRow[] | null;
  onOpen: (id: string, filter?: string) => void;
}) {
  const all = rows ?? [];
  const pending = all
    .filter((r) => r.status === "awaiting_approval")
    .sort((a, b) => SEVS.indexOf(a.severity ?? "low") - SEVS.indexOf(b.severity ?? "low"));
  const scored = all.filter((r) => r.severity);
  const bySev = SEVS.map((s) => ({ s, n: scored.filter((r) => r.severity === s).length }));
  const maxN = Math.max(1, ...bySev.map((b) => b.n));
  const benign = all.filter((r) => r.status === "closed_benign").length;
  const now = Date.now();

  return (
    <div className="page enter">
      <header className="page-head">
        <div>
          <h1 className="page-title">Overview</h1>
          <p className="page-sub">{useSession().me?.organization.name ?? "Organization"} · synthetic telemetry</p>
        </div>
      </header>

      <div className="stats">
        <div className="stat">
          <span className="stat-label">Awaiting your decision</span>
          <span className="stat-num">{stats ? (stats.investigations_by_status.awaiting_approval ?? 0) : "—"}</span>
          <span className="stat-note">Paused at the approval step</span>
        </div>
        <div className="stat">
          <span className="stat-label">Open incidents</span>
          <span className="stat-num">{stats?.open_incidents ?? "—"}</span>
          <span className="stat-note">{stats ? `${stats.critical_high_incidents} critical or high` : ""}</span>
        </div>
        <div className="stat">
          <span className="stat-label">Closed as benign</span>
          <span className="stat-num">{rows ? benign : "—"}</span>
          <span className="stat-note">{rows ? `of ${all.length} investigations, no analyst time used` : ""}</span>
        </div>
        <div className="stat">
          <span className="stat-label">Average time to triage</span>
          <span className="stat-num">
            {stats?.avg_time_to_triage_s != null ? stats.avg_time_to_triage_s.toFixed(1) : "—"}
            <small> s</small>
          </span>
          <span className="stat-note">Alert received to decision-ready</span>
        </div>
      </div>

      <div className="grid-2">
        <Panel title="Needs your decision" meta="Highest severity first" className="span-2">
          {pending.length === 0 ? (
            <Empty title="Queue is clear">Nothing is waiting for an analyst.</Empty>
          ) : (
            <ul className="decisions">
              {pending.map((r) => (
                <li key={r.investigation_id}>
                  <button type="button" className="decision-row" onClick={() => onOpen(r.investigation_id, "decision")}>
                    <SeverityLabel severity={r.severity} />
                    <span className="dr-title">{sentence(r.category ?? r.alert_type)}</span>
                    <span className="mono muted">{r.user_id ?? r.source_ip}</span>
                    <span className="dr-score">
                      <span className="minibar"><span className={`minibar-fill sev-bg-${r.severity}`} style={{ width: `${r.risk_score ?? 0}%` }} /></span>
                      <span className="mono">{r.risk_score}</span>
                    </span>
                    <span className="muted small">{fmtAgo(r.created_at, now)}</span>
                    <ArrowRight size={16} strokeWidth={1.5} className="muted" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Findings by severity" meta={`${scored.length} scored investigations`}>
          <ul className="ranked">
            {bySev.map(({ s, n }) => (
              <li key={s}>
                <SeverityLabel severity={s} />
                <span className="minibar"><span className={`minibar-fill sev-bg-${s}`} style={{ width: `${(n / maxN) * 100}%` }} /></span>
                <span className="mono">{n}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <Panel title="Recent investigations" meta="Click a row to open it in the queue">
        {all.length === 0 ? (
          <Empty title="No investigations yet">Press N or use New alert to submit one.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table table-click">
              <thead>
                <tr><th>Alert</th><th>Category</th><th>Subject</th><th>Severity</th><th className="num">Score</th><th className="num">Confidence</th><th>Status</th><th>Received</th></tr>
              </thead>
              <tbody>
                {all.slice(0, 12).map((r) => (
                  <tr key={r.investigation_id} onClick={() => onOpen(r.investigation_id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onOpen(r.investigation_id)}>
                    <td className="mono">{r.alert_id}</td>
                    <td>{sentence(r.category ?? r.alert_type)}</td>
                    <td className="mono">{r.user_id ?? r.source_ip ?? "—"}</td>
                    <td><SeverityLabel severity={r.severity} /></td>
                    <td className="num mono">{r.risk_score ?? "—"}</td>
                    <td className="num mono">{r.confidence != null ? `${Math.round(r.confidence * 100)}%` : "—"}</td>
                    <td><StatusText status={r.status} /></td>
                    <td className="muted">{fmtAgo(r.created_at, now)}</td>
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
