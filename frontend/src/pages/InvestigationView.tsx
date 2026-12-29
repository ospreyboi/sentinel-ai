import { AlertTriangle, Check, FileText, Loader2, X } from "lucide-react";
import { useMemo, useState } from "react";
import { api, ApiError } from "../api";
import { EvidenceTags, Kbd, Panel, SeverityLabel, StatusText } from "../components/bits";
import { EvidenceProvider } from "../components/EvidenceProvider";
import { ScoreBar } from "../components/ScoreBar";
import { Timeline } from "../components/Timeline";
import { useSession, useToast } from "../context";
import { can, fmtDateTime, fmtTime, LIVE_STATUSES, ROLE_LABEL, sentence, STEP_LABEL, useHotkeys, usePoll } from "../lib";
import type { InvestigationDetail } from "../types";

type Tab = "evidence" | "report" | "trace" | "policies" | "alert";
const ALL_STEPS = ["ingest_alert", "classify_alert", "collect_evidence", "correlate_events", "assess_risk",
  "retrieve_policies", "generate_report", "create_incident_draft", "human_review", "finalize"];

export function InvestigationView({ id, onChanged }: { id: string; onChanged: () => void }) {
  const canDecide = can(useSession().me, "decide");
  const [tab, setTab] = useState<Tab>("evidence");
  const [liveMs, setLiveMs] = useState(2000);
  const { data, error, reload } = usePoll(
    async () => {
      const d = await api.investigation(id);
      setLiveMs(LIVE_STATUSES.has(d.status) ? 1500 : 8000);
      return d;
    },
    liveMs,
    [id],
  );

  if (error) return <div className="detail-pad"><p className="form-error">{error.message}</p></div>;
  if (!data) return <div className="detail-pad muted"><Loader2 className="spin" size={16} /> Loading investigation</div>;

  const s = data.state;
  const live = LIVE_STATUSES.has(data.status);
  const tabs: [Tab, string, number?][] = [
    ["evidence", "Evidence", s.timeline?.length],
    ["report", "Report"],
    ["trace", "Agent trace", s.trace?.length],
    ["policies", "Policy references", s.policies?.length],
    ["alert", "Alert"],
  ];

  return (
    <EvidenceProvider events={s.timeline ?? []}>
    <div className="detail" key={id}>
      <header className="detail-head">
        <div className="detail-id">
          <span className="mono muted">{data.alert_id}</span>
          <StatusText status={data.status} />
        </div>
        <h1 className="detail-title">
          {sentence(s.alert_category ?? data.alert_type)}
          {data.user_id && <span className="muted"> · {data.user_id}</span>}
        </h1>
        <p className="detail-sub">
          {s.injection_findings?.some((f) => f.event_id === "ALERT")
            ? "Alert description withheld here because it contains instruction-like text. The raw payload is in the Alert tab."
            : data.alert.description.length > 160
              ? `${data.alert.description.slice(0, 160)}…`
              : data.alert.description}
        </p>
        <dl className="detail-facts">
          <div><dt>Severity</dt><dd><SeverityLabel severity={data.severity} /></dd></div>
          <div><dt>Source IP</dt><dd className="mono">{data.source_ip ?? "—"}</dd></div>
          <div><dt>Alert time</dt><dd className="mono">{fmtDateTime(data.alert.timestamp)}</dd></div>
          <div><dt>Incident</dt><dd>{s.incident ? `${sentence(s.incident.status)} · ${s.incident.incident_id.slice(0, 8)}` : "None"}</dd></div>
        </dl>
      </header>

      {s.injection_findings && s.injection_findings.length > 0 && (
        <div className="banner banner-warn">
          <AlertTriangle size={16} strokeWidth={1.5} />
          <div>
            <b>Instruction-like text found in the telemetry.</b> It was redacted before reaching the model and has no
            effect on the score or routing.
            <span className="banner-tags">
              <EvidenceTags ids={s.injection_findings.map((f) => f.event_id).filter((x) => x !== "ALERT")} />
            </span>
          </div>
        </div>
      )}

      <nav className="tabs" role="tablist">
        {tabs.map(([k, label, n]) => (
          <button key={k} role="tab" aria-selected={tab === k} className={`tab${tab === k ? " is-active" : ""}`} onClick={() => setTab(k)}>
            {label}
            {n != null && <span className="tab-count">{n}</span>}
          </button>
        ))}
      </nav>

      <div className="detail-body enter">
        {tab === "evidence" && <EvidenceTab d={data} live={live} />}
        {tab === "report" && <ReportTab d={data} />}
        {tab === "trace" && <TraceTab d={data} />}
        {tab === "policies" && <PoliciesTab d={data} />}
        {tab === "alert" && <pre className="code">{JSON.stringify(data.alert, null, 2)}</pre>}
      </div>

      {data.status === "awaiting_approval" &&
        (canDecide ? (
          <DecisionBar d={data} onDone={() => { reload(); onChanged(); }} />
        ) : (
          <div className="decision decision-readonly">
            <p className="decision-info">Waiting for an analyst or admin to decide. Your role has read-only access.</p>
          </div>
        ))}
    </div>
    </EvidenceProvider>
  );
}

function EvidenceTab({ d, live }: { d: InvestigationDetail; live: boolean }) {
  const s = d.state;
  if (live && !s.timeline) return <p className="muted"><Loader2 className="spin" size={16} /> Collecting evidence through the MCP server</p>;
  return (
    <div className="stack">
      <Panel title="Risk score" meta="Deterministic rules; the model explains the score but never sets it">
        <ScoreBar breakdown={s.score_breakdown ?? []} score={s.risk_score ?? 0} severity={s.severity} confidence={s.confidence} />
      </Panel>
      <Panel
        title="Correlated timeline"
        meta={`${s.timeline?.length ?? 0} events · search window ${s.lookback_hours ?? 24}h · hover a tag to locate it`}
      >
        <Timeline events={s.timeline ?? []} />
      </Panel>
      {s.timeline && s.timeline.length > 0 && <EventTable d={d} />}
    </div>
  );
}

function EventTable({ d }: { d: InvestigationDetail }) {
  const rows = [...(d.state.timeline ?? [])].reverse();
  return (
    <Panel title="Events" meta="Newest first">
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr><th>Time (UTC)</th><th>Event</th><th>Type</th><th>User</th><th>Source IP</th><th>Location / device</th></tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.event_id}>
                <td className="mono">{fmtTime(e.timestamp)}</td>
                <td><EvidenceTags ids={[e.event_id]} /></td>
                <td>{sentence(e.event_type)}</td>
                <td className="mono">{e.user_id ?? "—"}</td>
                <td className="mono">{e.source_ip ?? e.dest_ip ?? "—"}</td>
                <td className="muted">{[e.location, e.device].filter(Boolean).join(" · ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function ReportTab({ d }: { d: InvestigationDetail }) {
  const r = d.state.report;
  if (!r) return <p className="muted">The report is written after the risk assessment.</p>;
  const cc = r.citation_check;
  return (
    <div className="stack">
      <Panel
        title="Summary"
        meta={`Written by ${r.generated_by === "template" ? "the deterministic template" : r.generated_by.replace("llm:", "")} · ${cc.findings_valid} of ${cc.findings_total} findings backed by evidence`}
      >
        <p className="prose">{r.executive_summary}</p>
      </Panel>
      <Panel title="Findings">
        <ul className="findings">
          {r.key_findings.map((f, i) => (
            <li key={i}><span>{f.statement}</span><EvidenceTags ids={f.event_ids} /></li>
          ))}
        </ul>
        {cc.invalid_event_ids.length > 0 && (
          <p className="note">Removed {cc.invalid_event_ids.length} cited event IDs that do not exist in the evidence.</p>
        )}
      </Panel>
      {r.recommended_actions.length > 0 && (
        <Panel title="Recommended next steps" meta="Each step needs analyst approval; nothing has been executed">
          <ol className="actions">
            {r.recommended_actions.map((a, i) => (
              <li key={i}>
                <p>{a.action}</p>
                <p className="muted small">
                  <FileText size={14} strokeWidth={1.5} /> {a.policy_citation ?? "No matching policy citation"}
                </p>
              </li>
            ))}
          </ol>
        </Panel>
      )}
      {r.open_questions.length > 0 && (
        <Panel title="Open questions">
          <ul className="plain">{r.open_questions.map((q) => <li key={q}>{q}</li>)}</ul>
        </Panel>
      )}
    </div>
  );
}

function TraceTab({ d }: { d: InvestigationDetail }) {
  const trace = d.state.trace ?? [];
  const done = new Set(trace.map((t) => t.step));
  const pending = d.status === "awaiting_approval" ? "human_review" : null;
  const skipped = !d.state.needs_review && d.state.status ? new Set(["retrieve_policies", "create_incident_draft", "human_review"]) : new Set<string>();
  return (
    <Panel title="LangGraph execution" meta="Each step is checkpointed in Postgres, so a restart resumes here">
      <ol className="trace">
        {trace.map((t, i) => (
          <li key={i} className="trace-done">
            <span className="trace-icon"><Check size={14} strokeWidth={1.75} /></span>
            <span className="trace-step">{STEP_LABEL[t.step] ?? t.step}</span>
            <span className="trace-detail">{t.detail}</span>
            <span className="mono muted small">{fmtTime(t.at)}</span>
          </li>
        ))}
        {ALL_STEPS.filter((st) => !done.has(st) && !skipped.has(st)).map((st) => (
          <li key={st} className={st === pending ? "trace-wait" : "trace-todo"}>
            <span className="trace-icon">{st === pending ? <span className="live-dot" /> : null}</span>
            <span className="trace-step">{STEP_LABEL[st]}</span>
            <span className="trace-detail">{st === pending ? "Paused until an analyst decides" : ""}</span>
            <span />
          </li>
        ))}
      </ol>
      {d.state.errors && d.state.errors.length > 0 && (
        <div className="banner banner-warn">
          <AlertTriangle size={16} strokeWidth={1.5} />
          <div><b>Degraded but completed.</b> {d.state.errors.join(" · ")}</div>
        </div>
      )}
    </Panel>
  );
}

function PoliciesTab({ d }: { d: InvestigationDetail }) {
  const p = d.state.policies ?? [];
  if (!p.length) return <p className="muted">Policies are retrieved only when a finding needs human review.</p>;
  return (
    <div className="stack">
      {p.map((x) => (
        <Panel key={`${x.document_id}-${x.chunk_index}`} title={x.title} meta={`v${x.version} · ${x.section} · similarity ${x.score.toFixed(2)}`}>
          <p className="prose">{x.content}</p>
        </Panel>
      ))}
    </div>
  );
}

function DecisionBar({ d, onDone }: { d: InvestigationDetail; onDone: () => void }) {
  const { me } = useSession();
  const toast = useToast();
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState<null | "approve" | "reject">(null);
  const [denied, setDenied] = useState<string | null>(null);
  const allowed = useMemo(() => !!d.severity && !!me?.can_approve_severities.includes(d.severity), [me, d.severity]);

  const decide = async (decision: "approve" | "reject") => {
    if (busy) return;
    setBusy(decision);
    setDenied(null);
    try {
      const r = await api.decide(d.investigation_id, decision, comment);
      toast(`${decision === "approve" ? "Approved" : "Rejected"}: ${d.alert_id} is ${r.status}`, "positive");
      onDone();
    } catch (e) {
      const msg = e instanceof ApiError && e.status === 403 ? `Server refused (403): ${e.message}` : (e as Error).message;
      setDenied(msg);
      toast(msg, "negative");
    } finally {
      setBusy(null);
    }
  };

  useHotkeys({ a: () => decide("approve"), r: () => decide("reject") });

  return (
    <div className="decision">
      <div className="decision-info">
        <p><b>Decision required.</b> Approving confirms the draft incident and the recommended steps.</p>
        {!allowed && me && (
          <p className="decision-warn">
            Your role ({ROLE_LABEL[me.role] ?? me.role}) can decide {me.can_approve_severities.join(" and ")} findings. This one is{" "}
            {d.severity}, so the server will refuse it.
          </p>
        )}
        {denied && <p className="form-error">{denied}</p>}
      </div>
      <input
        className="input"
        placeholder="Comment for the audit log"
        value={comment}
        onChange={(e) => setComment(e.target.value)}
        maxLength={2000}
      />
      <button type="button" className="btn btn-secondary" onClick={() => decide("reject")} disabled={!!busy}>
        <X size={16} strokeWidth={1.5} /> Reject <Kbd>R</Kbd>
      </button>
      <button type="button" className="btn btn-primary" onClick={() => decide("approve")} disabled={!!busy}>
        <Check size={16} strokeWidth={1.5} /> Approve <Kbd>A</Kbd>
      </button>
    </div>
  );
}
