import { useMemo, useState, type ReactNode } from "react";
import { EvidenceContext } from "../context";
import type { SecEvent } from "../types";
import { EventDrawer } from "./overlays";

/** Scopes evidence hover/open state to one investigation's events. */
export function EvidenceProvider({ events, children }: { events: SecEvent[]; children: ReactNode }) {
  const [hovered, setHoveredState] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<string | null>(null);
  const map = useMemo(() => new Map(events.map((e) => [e.event_id, e])), [events]);
  const value = useMemo(
    () => ({ hovered, setHovered: (ids: string[]) => setHoveredState(new Set(ids)), openEvent: setOpen, events: map }),
    [hovered, map],
  );
  const ev = open ? map.get(open) : undefined;
  return (
    <EvidenceContext.Provider value={value}>
      {children}
      {ev && <EventDrawer event={ev} onClose={() => setOpen(null)} />}
    </EvidenceContext.Provider>
  );
}
