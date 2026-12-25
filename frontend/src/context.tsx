import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import type { Me, SecEvent } from "./types";

// ------------------------------------------------------------------ session
export interface DemoAnalyst {
  key: string;
  label: string;
}

// Demo API keys seeded by scripts/seed.py. Real deployments replace this with SSO.
export const DEMO_ANALYSTS: DemoAnalyst[] = [
  { key: import.meta.env.VITE_DEMO_KEY_L1 ?? "l1-demo-key", label: "Priya · L1 analyst" },
  { key: import.meta.env.VITE_DEMO_KEY_L2 ?? "l2-demo-key", label: "Rahul · L2 analyst" },
  { key: import.meta.env.VITE_DEMO_KEY_MANAGER ?? "mgr-demo-key", label: "Anita · SOC manager" },
];

export const SessionContext = createContext<{ me: Me | null }>({ me: null });
export const useSession = () => useContext(SessionContext);

// ------------------------------------------------------------------ evidence (signature)
// Evidence tags anywhere on the page can light up the matching events in the timeline,
// and open the full event record in a drawer.
interface EvidenceCtx {
  hovered: Set<string>;
  setHovered: (ids: string[]) => void;
  openEvent: (id: string) => void;
  events: Map<string, SecEvent>;
}
export const EvidenceContext = createContext<EvidenceCtx>({
  hovered: new Set(),
  setHovered: () => {},
  openEvent: () => {},
  events: new Map(),
});
export const useEvidence = () => useContext(EvidenceContext);

// ------------------------------------------------------------------ toasts
export interface Toast {
  id: number;
  tone: "neutral" | "positive" | "negative";
  text: string;
}
const ToastContext = createContext<(text: string, tone?: Toast["tone"]) => void>(() => {});
export const useToast = () => useContext(ToastContext);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((text: string, tone: Toast["tone"] = "neutral") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-2), { id, text, tone }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4500);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.tone}`}>
            <span className="toast-dot" />
            {t.text}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}
