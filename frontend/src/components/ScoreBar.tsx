import { useState } from "react";
import { useEvidence } from "../context";
import { INDICATOR_LABEL } from "../lib";
import type { Indicator, Severity } from "../types";
import { EvidenceTags, SeverityLabel } from "./bits";

const BANDS = [
  { at: 0, label: "Low" },
  { at: 30, label: "Medium" },
  { at: 50, label: "High" },
  { at: 75, label: "Critical" },
];

/** Moment 2: the deterministic score as one bar made of the indicators that produced it. */
export function ScoreBar({
  breakdown,
  score,
  severity,
  confidence,
}: {
  breakdown: Indicator[];
  score: number;
  severity?: Severity;
  confidence?: number;
}) {
  const { setHovered } = useEvidence();
  const [active, setActive] = useState<number | null>(null);

  const focus = (i: number | null) => {
    setActive(i);
    setHovered(i == null ? [] : breakdown[i].event_ids);
  };

  let offset = 0;
  const segments = breakdown.map((b, i) => {
    const width = Math.min(b.points, 100 - offset);
    const seg = { ...b, left: offset, width, i };
    offset += width;
    return seg;
  });

  return (
    <div className="score">
      <div className="score-head">
        <div className="score-figure">
          <span className="score-num">{score}</span>
          <span className="score-of">/100</span>
        </div>
        <div className="score-side">
          <SeverityLabel severity={severity} />
          <span className="score-conf">
            Evidence confidence <b>{confidence == null ? "—" : `${Math.round(confidence * 100)}%`}</b>
          </span>
        </div>
      </div>

      <div className="score-track" onMouseLeave={() => focus(null)}>
        {segments.map((s) => (
          <button
            type="button"
            key={s.indicator}
            className={`score-seg seg-${s.i % 4}${active === s.i ? " is-active" : ""}${
              active != null && active !== s.i ? " is-dim" : ""
            }`}
            style={{ left: `${s.left}%`, width: `${s.width}%` }}
            onMouseEnter={() => focus(s.i)}
            onFocus={() => focus(s.i)}
            onBlur={() => focus(null)}
            aria-label={`${INDICATOR_LABEL[s.indicator] ?? s.indicator}, ${s.points} points`}
          />
        ))}
        {BANDS.slice(1).map((b) => (
          <span key={b.at} className="score-tick" style={{ left: `${b.at}%` }} />
        ))}
      </div>
      <div className="score-scale">
        {BANDS.map((b, i) => (
          <span
            key={b.at}
            style={{ left: `${b.at}%`, width: `${(BANDS[i + 1]?.at ?? 100) - b.at}%` }}
            className={severity && b.label.toLowerCase() === severity ? "is-current" : ""}
          >
            {b.label} <em>{b.at}</em>
          </span>
        ))}
      </div>

      {breakdown.length === 0 ? (
        <p className="muted small">No indicators triggered by the available evidence.</p>
      ) : (
        <ol className="indicators">
          {breakdown.map((b, i) => (
            <li
              key={b.indicator}
              className={active === i ? "is-active" : ""}
              onMouseEnter={() => focus(i)}
              onMouseLeave={() => focus(null)}
            >
              <span className={`ind-swatch seg-${i % 4}`} />
              <span className="ind-name">{INDICATOR_LABEL[b.indicator] ?? b.indicator}</span>
              <span className="ind-pts">+{b.points}</span>
              <span className="ind-reason">{b.reason}</span>
              <EvidenceTags ids={b.event_ids} max={3} />
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
