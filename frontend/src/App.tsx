import { FileWarning, Gavel, Inbox, LayoutDashboard, LogOut, Plus, ScrollText } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { api, setUnauthorizedHandler } from "./api";
import { Kbd } from "./components/bits";
import { NewAlertDrawer, ShortcutsDialog } from "./components/overlays";
import { SessionContext, ToastProvider, useToast } from "./context";
import { can, ROLE_LABEL, useHotkeys, usePoll, useRoute } from "./lib";
import { Overview } from "./pages/Overview";
import { Queue, type QueueFilter } from "./pages/Queue";
import { Audit, Incidents } from "./pages/Records";
import { SignIn } from "./pages/SignIn";
import type { Me } from "./types";

export default function App() {
  // undefined = still checking the session cookie, null = signed out
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [notice, setNotice] = useState<string | undefined>();

  useEffect(() => {
    api.me().then(setMe, () => setMe(null));
    setUnauthorizedHandler(() => {
      setNotice("Your session ended. Sign in again");
      setMe(null);
    });
  }, []);

  if (me === undefined) return <div className="signin" aria-busy="true" />;
  return (
    <ToastProvider>
      {me === null ? (
        <SignIn notice={notice} onSignedIn={(m) => { setNotice(undefined); setMe(m); }} />
      ) : (
        // Remount per user so every view refetches with the new role
        <Console key={me.id} me={me} onSignedOut={() => { setNotice(undefined); setMe(null); }} />
      )}
    </ToastProvider>
  );
}

function Console({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const [route, go] = useRoute();
  const [newAlert, setNewAlert] = useState(false);
  const [help, setHelp] = useState(false);
  const gPending = useRef(0);
  const toast = useToast();
  const mayInvestigate = can(me, "investigate");

  const signOut = async (everywhere: boolean) => {
    try {
      await (everywhere ? api.logoutAll() : api.logout());
    } catch {
      /* already signed out server-side: fall through */
    }
    if (everywhere) toast("Signed out on every device", "positive");
    onSignedOut();
  };

  const inv = usePoll(api.investigations, 3000);
  const stats = usePoll(api.stats, 5000);
  const health = usePoll(api.health, 15000);

  const filter = (route.params.get("filter") as QueueFilter) ?? "all";
  const selected = route.params.get("id");
  const openInQueue = useCallback(
    (id: string, f?: string) => go("queue", { filter: f ?? filter, id }),
    [go, filter],
  );
  const pendingCount = (inv.data ?? []).filter((r) => r.status === "awaiting_approval").length;

  const nav = (page: "overview" | "queue" | "incidents" | "audit") => () => {
    if (Date.now() - gPending.current < 900) {
      gPending.current = 0;
      go(page);
    }
  };
  useHotkeys(
    {
      n: () => mayInvestigate && setNewAlert(true),
      "?": () => setHelp(true),
      g: () => (gPending.current = Date.now()),
      o: nav("overview"),
      q: nav("queue"),
      i: nav("incidents"),
      l: nav("audit"),
    },
    !newAlert && !help,
  );

  return (
    <SessionContext.Provider value={{ me }}>
      <div className="shell">
        <aside className="sidebar">
          <div className="brand">
            <svg width="20" height="20" viewBox="0 0 32 32" aria-hidden>
              <path d="M16 4l9 3.4v7.3c0 5.6-3.8 10-9 11.9-5.2-1.9-9-6.3-9-11.9V7.4z" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinejoin="round" />
              <path d="M12 16h8" stroke="var(--accent)" strokeWidth="2.2" strokeLinecap="round" />
            </svg>
            <span>SentinelAI</span>
          </div>

          {mayInvestigate && (
            <button type="button" className="btn btn-primary btn-block" onClick={() => setNewAlert(true)}>
              <Plus size={16} strokeWidth={1.5} /> New alert <Kbd>N</Kbd>
            </button>
          )}

          <nav className="nav">
            <p className="nav-label">Triage</p>
            <NavItem icon={<LayoutDashboard size={16} strokeWidth={1.5} />} active={route.page === "overview"} onClick={() => go("overview")}>
              Overview
            </NavItem>
            <NavItem icon={<Inbox size={16} strokeWidth={1.5} />} active={route.page === "queue" && filter !== "decision"} onClick={() => go("queue", { filter: "all" })} count={inv.data?.length}>
              Alert queue
            </NavItem>
            <NavItem icon={<Gavel size={16} strokeWidth={1.5} />} active={route.page === "queue" && filter === "decision"} onClick={() => go("queue", { filter: "decision" })} count={pendingCount} emphasise={pendingCount > 0}>
              Needs decision
            </NavItem>
            <p className="nav-label">Records</p>
            <NavItem icon={<FileWarning size={16} strokeWidth={1.5} />} active={route.page === "incidents"} onClick={() => go("incidents")}>
              Incidents
            </NavItem>
            {can(me, "view_audit") && (
              <NavItem icon={<ScrollText size={16} strokeWidth={1.5} />} active={route.page === "audit"} onClick={() => go("audit")}>
                Audit log
              </NavItem>
            )}
          </nav>

          <div className="sidebar-foot">
            <div className="whoami">
              <span className="whoami-name">{me.full_name ?? me.email}</span>
              <span className="whoami-meta">{ROLE_LABEL[me.role] ?? me.role} · {me.organization.name}</span>
            </div>
            <p className="role-note">
              {me.can_approve_severities.length === 0
                ? "Read-only access"
                : `Decides ${me.can_approve_severities.length === 4 ? "all severities" : me.can_approve_severities.join(", ")}`}
            </p>
            <div className="signout-row">
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => signOut(false)}>
                <LogOut size={16} strokeWidth={1.5} /> Sign out
              </button>
              <button type="button" className="link-btn" onClick={() => signOut(true)}>
                Sign out everywhere
              </button>
            </div>
            <div className="sys">
              <span className={`sys-dot${health.data ? " is-up" : ""}`} />
              <span>{health.data ? "API online" : "API unreachable"}</span>
              <span className="muted">·</span>
              <span className="muted">{health.data ? (health.data.llm === "none" ? "Template reports" : health.data.llm.split(":").pop()) : "—"}</span>
            </div>
            <button type="button" className="link-btn" onClick={() => setHelp(true)}>
              Keyboard shortcuts <Kbd>?</Kbd>
            </button>
          </div>
        </aside>

        <main className="main">
          {inv.error && inv.error.status === 0 && (
            <div className="banner banner-error">Cannot reach the backend. Check that the api container is running.</div>
          )}
          {route.page === "overview" && <Overview stats={stats.data} rows={inv.data} onOpen={openInQueue} />}
          {route.page === "queue" && (
            <Queue
              rows={inv.data}
              filter={filter}
              selected={selected}
              onFilter={(f) => go("queue", { filter: f })}
              onSelect={(id) => go("queue", { filter, id })}
              onChanged={() => {
                inv.reload();
                stats.reload();
              }}
            />
          )}
          {route.page === "incidents" && <Incidents />}
          {route.page === "audit" && can(me, "view_audit") && <Audit />}
        </main>
      </div>

      {newAlert && mayInvestigate && (
        <NewAlertDrawer
          onClose={() => setNewAlert(false)}
          onCreated={(id) => {
            setNewAlert(false);
            inv.reload();
            go("queue", { filter: "all", id });
          }}
        />
      )}
      {help && <ShortcutsDialog onClose={() => setHelp(false)} />}
    </SessionContext.Provider>
  );
}

function NavItem({
  icon,
  children,
  active,
  onClick,
  count,
  emphasise,
}: {
  icon: ReactNode;
  children: ReactNode;
  active: boolean;
  onClick: () => void;
  count?: number;
  emphasise?: boolean;
}) {
  return (
    <button type="button" className={`nav-item${active ? " is-active" : ""}`} onClick={onClick} aria-current={active ? "page" : undefined}>
      <span className="nav-icon">{icon}</span>
      <span className="nav-text">{children}</span>
      {count != null && <span className={`nav-count${emphasise ? " is-accent" : ""}`}>{count}</span>}
    </button>
  );
}
