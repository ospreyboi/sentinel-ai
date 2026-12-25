import { Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Empty, Kbd, StatusText } from "../components/bits";
import { fmtAgo, LIVE_STATUSES, sentence, useHotkeys } from "../lib";
import type { InvestigationRow } from "../types";
import { InvestigationView } from "./InvestigationView";

export type QueueFilter = "all" | "decision" | "active" | "closed";
const FILTERS: [QueueFilter, string][] = [
  ["all", "All"],
  ["decision", "Needs decision"],
  ["active", "Investigating"],
  ["closed", "Closed"],
];
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function matches(r: InvestigationRow, f: QueueFilter) {
  if (f === "decision") return r.status === "awaiting_approval";
  if (f === "active") return LIVE_STATUSES.has(r.status);
  if (f === "closed") return ["approved", "rejected", "closed_benign", "failed"].includes(r.status);
  return true;
}

export function Queue({
  rows,
  filter,
  selected,
  onFilter,
  onSelect,
  onChanged,
}: {
  rows: InvestigationRow[] | null;
  filter: QueueFilter;
  selected: string | null;
  onFilter: (f: QueueFilter) => void;
  onSelect: (id: string) => void;
  onChanged: () => void;
}) {
  const [q, setQ] = useState("");
  const search = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);

  const visible = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (rows ?? [])
      .filter((r) => matches(r, filter))
      .filter((r) =>
        !needle ||
        [r.alert_id, r.user_id, r.source_ip, r.category, r.alert_type].some((v) => v?.toLowerCase().includes(needle)),
      )
      .sort((a, b) =>
        filter === "decision"
          ? (SEV_RANK[a.severity ?? "low"] ?? 9) - (SEV_RANK[b.severity ?? "low"] ?? 9)
          : (b.created_at ?? "").localeCompare(a.created_at ?? ""),
      );
  }, [rows, filter, q]);

  const counts = useMemo(
    () => Object.fromEntries(FILTERS.map(([f]) => [f, (rows ?? []).filter((r) => matches(r, f)).length])),
    [rows],
  );

  // Keep a selection when the list has items.
  useEffect(() => {
    if (!selected && visible[0]) onSelect(visible[0].investigation_id);
  }, [selected, visible, onSelect]);

  useEffect(() => {
    listRef.current?.querySelector(".qrow.is-selected")?.scrollIntoView({ block: "nearest" });
  }, [selected]);

  const move = (d: number) => {
    const i = visible.findIndex((r) => r.investigation_id === selected);
    const next = visible[Math.min(visible.length - 1, Math.max(0, i + d))];
    if (next) onSelect(next.investigation_id);
  };
  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    ArrowDown: () => move(1),
    ArrowUp: () => move(-1),
    "/": () => search.current?.focus(),
    Escape: () => search.current?.blur(),
  });

  const now = Date.now();
  return (
    <div className="queue">
      <aside className="qlist">
        <div className="qtools">
          <label className="search">
            <Search size={16} strokeWidth={1.5} />
            <input ref={search} placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search the queue" />
            <Kbd>/</Kbd>
          </label>
          <div className="segmented" role="tablist">
            {FILTERS.map(([f, label]) => (
              <button key={f} role="tab" aria-selected={filter === f} className={filter === f ? "is-active" : ""} onClick={() => onFilter(f)}>
                {label} <span className="seg-count">{counts[f]}</span>
              </button>
            ))}
          </div>
        </div>
        {rows && visible.length === 0 ? (
          <Empty title="Nothing here">No investigations match this filter.</Empty>
        ) : (
          <ul className="qrows" ref={listRef}>
            {visible.map((r) => (
              <li key={r.investigation_id}>
                <button
                  type="button"
                  className={`qrow${selected === r.investigation_id ? " is-selected" : ""}`}
                  onClick={() => onSelect(r.investigation_id)}
                >
                  <span className={`qsev sev-${r.severity ?? "none"}`} aria-label={r.severity ?? "unscored"} />
                  <span className="qmain">
                    <span className="qtitle">{sentence(r.category ?? r.alert_type)}</span>
                    <span className="qmeta mono">{r.alert_id} · {r.user_id ?? r.source_ip ?? "—"}</span>
                  </span>
                  <span className="qside">
                    <span className="qscore mono">{r.risk_score ?? "—"}</span>
                    <span className="qtime">{fmtAgo(r.created_at, now)}</span>
                  </span>
                  <span className="qstatus"><StatusText status={r.status} /></span>
                </button>
              </li>
            ))}
          </ul>
        )}
        <p className="qhint"><Kbd>J</Kbd><Kbd>K</Kbd> move · <Kbd>A</Kbd> approve · <Kbd>R</Kbd> reject · <Kbd>?</Kbd> all shortcuts</p>
      </aside>
      <section className="qdetail">
        {selected ? (
          <InvestigationView id={selected} onChanged={onChanged} />
        ) : (
          <Empty title="No investigation selected">Submit an alert with New alert, or press N.</Empty>
        )}
      </section>
    </div>
  );
}
