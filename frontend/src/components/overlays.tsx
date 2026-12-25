import { X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api } from "../api";
import { useToast } from "../context";
import { fmtDateTime, sentence, useHotkeys } from "../lib";
import type { Scenario, SecEvent } from "../types";
import { Kbd, SeverityLabel } from "./bits";

export function Drawer({
  title,
  meta,
  onClose,
  children,
  footer,
  wide = false,
}: {
  title: ReactNode;
  meta?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  useHotkeys({ Escape: onClose });
  return (
    <div className="overlay" onMouseDown={onClose}>
      <aside
        className={`drawer${wide ? " drawer-wide" : ""}`}
        role="dialog"
        aria-modal="true"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <header className="drawer-head">
          <div>
            <h2 className="drawer-title">{title}</h2>
            {meta && <p className="panel-meta">{meta}</p>}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} strokeWidth={1.5} />
          </button>
        </header>
        <div className="drawer-body">{children}</div>
        {footer && <footer className="drawer-foot">{footer}</footer>}
      </aside>
    </div>
  );
}

const EVENT_FIELDS: [keyof SecEvent, string][] = [
  ["timestamp", "Time"],
  ["source", "Source"],
  ["event_type", "Event"],
  ["status", "Status"],
  ["user_id", "User"],
  ["source_ip", "Source IP"],
  ["dest_ip", "Destination IP"],
  ["dest_port", "Destination port"],
  ["endpoint_id", "Endpoint"],
  ["device", "Device"],
  ["location", "Location"],
  ["severity", "Severity"],
];

export function EventDrawer({ event, onClose }: { event: SecEvent; onClose: () => void }) {
  return (
    <Drawer title={<span className="mono">{event.event_id}</span>} meta={sentence(event.event_type)} onClose={onClose}>
      <dl className="fields">
        {EVENT_FIELDS.filter(([k]) => event[k] != null && event[k] !== "").map(([k, label]) => (
          <div key={k}>
            <dt>{label}</dt>
            <dd className={k === "timestamp" || k.includes("ip") || k === "dest_port" ? "mono" : ""}>
              {k === "timestamp" ? fmtDateTime(event.timestamp) : String(event[k])}
            </dd>
          </div>
        ))}
        {event.links && event.links.length > 0 && (
          <div>
            <dt>Correlated by</dt>
            <dd>{event.links.map(sentence).join(", ")}</dd>
          </div>
        )}
      </dl>
      {event.message && (
        <>
          <h3 className="subhead">Raw message</h3>
          <p className="note">Untrusted log text. Shown as data, never sent to the model as instructions.</p>
          <pre className="code">{event.message}</pre>
        </>
      )}
    </Drawer>
  );
}

export function NewAlertDrawer({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const toast = useToast();
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [picked, setPicked] = useState<string>("");
  const [raw, setRaw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.scenarios().then((s) => {
      setScenarios(s);
      if (s[0]) {
        setPicked(s[0].id);
        setRaw(JSON.stringify(s[0].alert, null, 2));
      }
    }, (e) => setError(e.message));
  }, []);

  const pick = (s: Scenario) => {
    setPicked(s.id);
    setRaw(JSON.stringify(s.alert, null, 2));
    setError(null);
  };

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.submitAlert(JSON.parse(raw));
      toast(res.duplicate ? "Alert already investigated, opening it" : "Investigation started", "positive");
      onCreated(res.investigation_id);
    } catch (e) {
      setError(e instanceof SyntaxError ? `Invalid JSON: ${e.message}` : (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const submitAll = async () => {
    setBusy(true);
    await Promise.allSettled(scenarios.map((s) => api.submitAlert(s.alert)));
    setBusy(false);
    toast(`${scenarios.length} demo alerts submitted`, "positive");
    onClose();
  };

  return (
    <Drawer
      wide
      title="New alert"
      meta="Pick a demo scenario that matches the seeded data, or edit the JSON"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-ghost" onClick={submitAll} disabled={busy || !scenarios.length}>
            Submit all demo alerts
          </button>
          <button type="button" className="btn btn-primary" onClick={submit} disabled={busy}>
            {busy ? "Submitting" : "Start investigation"}
          </button>
        </>
      }
    >
      <div className="scenario-grid">
        <ul className="scenario-list" role="listbox" aria-label="Demo scenarios">
          {scenarios.map((s) => (
            <li key={s.id}>
              <button
                type="button"
                role="option"
                aria-selected={picked === s.id}
                className={`scenario${picked === s.id ? " is-selected" : ""}`}
                onClick={() => pick(s)}
              >
                <span className="mono muted">{s.id}</span>
                <span>{s.name}</span>
                <SeverityLabel severity={s.expected.severity} />
              </button>
            </li>
          ))}
        </ul>
        <div className="json-edit">
          <label className="field-label" htmlFor="alert-json">Alert payload</label>
          <textarea id="alert-json" className="textarea mono" spellCheck={false} value={raw} onChange={(e) => setRaw(e.target.value)} />
          {error && <p className="form-error">{error}</p>}
        </div>
      </div>
    </Drawer>
  );
}

export function ShortcutsDialog({ onClose }: { onClose: () => void }) {
  const rows: [string, string][] = [
    ["J / K", "Next / previous investigation"],
    ["A", "Approve the open investigation"],
    ["R", "Reject the open investigation"],
    ["N", "New alert"],
    ["/", "Search the queue"],
    ["G then O · Q · I · L", "Go to Overview, Queue, Incidents, Audit log"],
    ["Esc", "Close a drawer"],
    ["?", "Show this list"],
  ];
  return (
    <Drawer title="Keyboard shortcuts" onClose={onClose}>
      <dl className="fields">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt>{v}</dt>
            <dd>
              {k.split(" ").map((p, i) => (p.length <= 3 && p !== "then" ? <Kbd key={i}>{p}</Kbd> : <span key={i} className="muted"> {p} </span>))}
            </dd>
          </div>
        ))}
      </dl>
    </Drawer>
  );
}
