import { LogIn } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import { ROLE_LABEL } from "../lib";
import type { AuthOptions, Me } from "../types";

/** The only public screen. There is no sign-up: accounts are created by an admin
 *  (first admin: `python -m scripts.users create-admin`). */
export function SignIn({ onSignedIn, notice }: { onSignedIn: (me: Me) => void; notice?: string }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [opts, setOpts] = useState<AuthOptions | null>(null);

  useEffect(() => {
    api.authOptions().then(setOpts, () => setOpts(null));
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.login(email, password);
      onSignedIn(await api.me());
    } catch (err) {
      const status = err instanceof ApiError ? err.status : 0;
      setError(
        status === 429
          ? "Too many attempts. Wait a few minutes and try again"
          : status === 0
            ? "Cannot reach the backend"
            : status === 403
              ? "This page's address is not allowed to sign in (check FRONTEND_ORIGIN)"
              : "Invalid email or password",
      );
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="signin">
      <form className="signin-card" onSubmit={submit} noValidate>
        <div className="brand">
          <svg width="20" height="20" viewBox="0 0 32 32" aria-hidden>
            <path d="M16 4l9 3.4v7.3c0 5.6-3.8 10-9 11.9-5.2-1.9-9-6.3-9-11.9V7.4z" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinejoin="round" />
            <path d="M12 16h8" stroke="var(--accent)" strokeWidth="2.2" strokeLinecap="round" />
          </svg>
          <span>SentinelAI</span>
        </div>
        <h1 className="signin-title">Sign in to the SOC console</h1>
        {notice && <p className="signin-notice">{notice}</p>}

        <label className="field-label" htmlFor="email">Email</label>
        <input id="email" className="input" type="email" autoComplete="username" value={email}
          onChange={(e) => setEmail(e.target.value)} required autoFocus />
        <label className="field-label" htmlFor="password">Password</label>
        <input id="password" className="input" type="password" autoComplete="current-password" value={password}
          onChange={(e) => setPassword(e.target.value)} required />
        {error && <p className="form-error" role="alert">{error}</p>}
        <button type="submit" className="btn btn-primary btn-block" disabled={busy || !email || !password}>
          <LogIn size={16} strokeWidth={1.5} /> {busy ? "Signing in" : "Sign in"}
        </button>

        {opts?.demo_mode && opts.demo_accounts && (
          <div className="signin-demo">
            <p className="field-label">Demo accounts (synthetic data only)</p>
            {opts.demo_accounts.map((a) => (
              <button key={a.email} type="button" className="demo-account"
                onClick={() => { setEmail(a.email); setPassword(opts.demo_password ?? ""); setError(null); }}>
                <span>{ROLE_LABEL[a.role] ?? a.role}</span>
                <span className="mono muted">{a.email}</span>
              </button>
            ))}
          </div>
        )}
      </form>
    </div>
  );
}
