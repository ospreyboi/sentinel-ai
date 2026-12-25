import type { ReactNode } from "react";
import { useEvidence } from "../context";
import { LIVE_STATUSES, STATUS_LABEL } from "../lib";
import type { Severity } from "../types";

export function SeverityLabel({ severity }: { severity?: Severity | null }) {
  if (!severity) return <span className="sev sev-none">Unscored</span>;
  return (
    <span className={`sev sev-${severity}`}>
      <span className="sev-dot" />
      {severity.charAt(0).toUpperCase() + severity.slice(1)}
    </span>
  );
}

export function StatusText({ status }: { status: string }) {
  const live = LIVE_STATUSES.has(status);
  return (
    <span className={`status status-${status}`}>
      {live && <span className="live-dot" aria-hidden />}
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}

/** Signature detail: an exhibit label for one event. Hover lights it up in the timeline. */
export function EvidenceTag({ id }: { id: string }) {
  const { hovered, setHovered, openEvent, events } = useEvidence();
  const known = events.has(id);
  return (
    <button
      type="button"
      className={`etag${hovered.has(id) ? " is-hot" : ""}${known ? "" : " is-missing"}`}
      onMouseEnter={() => setHovered([id])}
      onMouseLeave={() => setHovered([])}
      onFocus={() => setHovered([id])}
      onBlur={() => setHovered([])}
      onClick={() => known && openEvent(id)}
      title={known ? "Open event record" : "Event not in this investigation's timeline"}
    >
      {id}
    </button>
  );
}

export function EvidenceTags({ ids, max = 4 }: { ids: string[]; max?: number }) {
  const { setHovered } = useEvidence();
  const shown = ids.slice(0, max);
  const rest = ids.length - shown.length;
  return (
    <span className="etags">
      {shown.map((id) => (
        <EvidenceTag key={id} id={id} />
      ))}
      {rest > 0 && (
        <button
          type="button"
          className="etag-more"
          onMouseEnter={() => setHovered(ids)}
          onMouseLeave={() => setHovered([])}
        >
          +{rest} more
        </button>
      )}
    </span>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}

export function Panel({
  title,
  meta,
  actions,
  children,
  className = "",
}: {
  title?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {(title || actions) && (
        <header className="panel-head">
          <div>
            {title && <h2 className="panel-title">{title}</h2>}
            {meta && <p className="panel-meta">{meta}</p>}
          </div>
          {actions && <div className="panel-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <p className="empty-title">{title}</p>
      {children && <p className="empty-body">{children}</p>}
    </div>
  );
}
