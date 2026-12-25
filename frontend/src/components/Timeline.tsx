import { useEffect, useMemo, useRef, useState } from "react";
import { useEvidence } from "../context";
import { fmtTime, sentence } from "../lib";
import type { SecEvent } from "../types";

const LANES = [
  { key: "auth", label: "Authentication" },
  { key: "endpoint", label: "Endpoint" },
  { key: "firewall", label: "Network" },
  { key: "web", label: "Web traffic" },
];

const KIND: Record<string, string> = {
  login_failure: "fail",
  login_success: "ok",
  endpoint_alert: "edr",
  connection_allowed: "net",
  connection_denied: "net",
  http_request: "net",
  web_attack: "atk",
};

const LEGEND: [string, string][] = [
  ["fail", "Failed login"],
  ["ok", "Successful login"],
  ["edr", "Endpoint alert"],
  ["atk", "Web attack"],
  ["net", "Network / web request"],
];

const LEFT = 112;
const RIGHT = 16;
const LANE_H = 40;
const TOP = 12;

/** Moment 1: every correlated event on one time axis, one lane per telemetry source. */
export function Timeline({ events }: { events: SecEvent[] }) {
  const { hovered, setHovered, openEvent } = useEvidence();
  const wrap = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(720);
  const [tip, setTip] = useState<{ e: SecEvent; x: number; y: number } | null>(null);

  useEffect(() => {
    if (!wrap.current) return;
    const ro = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    ro.observe(wrap.current);
    return () => ro.disconnect();
  }, []);

  const lanes = LANES.filter((l) => events.some((e) => e.source === l.key));
  const { t0, t1 } = useMemo(() => {
    const ts = events.map((e) => new Date(e.timestamp).getTime());
    const min = Math.min(...ts);
    const max = Math.max(...ts);
    const pad = Math.max((max - min) * 0.06, 60_000);
    return { t0: min - pad, t1: max + pad };
  }, [events]);

  if (events.length === 0) return <p className="muted small">No events were found for this alert.</p>;

  const plotW = Math.max(200, width - LEFT - RIGHT);
  const x = (iso: string) => LEFT + ((new Date(iso).getTime() - t0) / (t1 - t0)) * plotW;
  const laneY = (src: string) => TOP + lanes.findIndex((l) => l.key === src) * LANE_H + LANE_H / 2;
  const height = TOP + lanes.length * LANE_H + 28;
  const ticks = Array.from({ length: 5 }, (_, i) => t0 + ((t1 - t0) * (i + 0.5)) / 5);
  const anyHot = hovered.size > 0;

  return (
    <div className="timeline" ref={wrap}>
      <div className="timeline-legend">
        {LEGEND.filter(([k]) => events.some((e) => (KIND[e.event_type] ?? "net") === k)).map(([k, label]) => (
          <span key={k}><i className={`mk mk-${k}`} />{label}</span>
        ))}
      </div>
      <svg width={width} height={height} role="img" aria-label="Correlated event timeline">
        {lanes.map((l, i) => (
          <g key={l.key}>
            <line className="tl-lane" x1={LEFT} x2={LEFT + plotW} y1={TOP + i * LANE_H + LANE_H / 2} y2={TOP + i * LANE_H + LANE_H / 2} />
            <text className="tl-lane-label" x={0} y={TOP + i * LANE_H + LANE_H / 2 + 4}>{l.label}</text>
          </g>
        ))}
        {ticks.map((t) => {
          const tx = LEFT + ((t - t0) / (t1 - t0)) * plotW;
          return (
            <g key={t}>
              <line className="tl-grid" x1={tx} x2={tx} y1={TOP} y2={TOP + lanes.length * LANE_H} />
              <text className="tl-tick" x={tx} y={height - 6} textAnchor="middle">
                {new Date(t).toISOString().slice(11, 16)}
              </text>
            </g>
          );
        })}
        {events.map((e) => {
          const hot = hovered.has(e.event_id);
          const cx = x(e.timestamp);
          const cy = laneY(e.source);
          return (
            <g
              key={e.event_id}
              className={`tl-mark mk-${KIND[e.event_type] ?? "net"}${hot ? " is-hot" : ""}${anyHot && !hot ? " is-dim" : ""}`}
              onMouseEnter={() => {
                setHovered([e.event_id]);
                setTip({ e, x: cx, y: cy });
              }}
              onMouseLeave={() => {
                setHovered([]);
                setTip(null);
              }}
              onClick={() => openEvent(e.event_id)}
            >
              <circle cx={cx} cy={cy} r={12} className="tl-hit" />
              {hot && <circle cx={cx} cy={cy} r={8} className="tl-ring" />}
              <circle cx={cx} cy={cy} r={["login_success", "endpoint_alert", "web_attack"].includes(e.event_type) ? 5 : e.source === "web" ? 3 : 4} />
            </g>
          );
        })}
      </svg>
      {tip && (
        <div className="tl-tip" style={{ left: Math.min(tip.x + 12, width - 220), top: tip.y + 10 }}>
          <div className="mono small">{tip.e.event_id} · {fmtTime(tip.e.timestamp)}</div>
          <div>{sentence(tip.e.event_type)}</div>
          <div className="muted small">
            {[tip.e.user_id, tip.e.source_ip, tip.e.dest_ip && `→ ${tip.e.dest_ip}`, tip.e.location]
              .filter(Boolean)
              .join(" · ")}
          </div>
        </div>
      )}
    </div>
  );
}
