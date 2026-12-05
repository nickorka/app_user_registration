import { useCallback, useEffect, useState } from 'react';
import { api } from './api.js';

// The current "application" is chosen with ?app=APP_CODE so one client can act as several apps.
const appFromUrl = () => new URLSearchParams(window.location.search).get('app') || 'APP_A';

export default function App() {
  const [appCode, setAppCode] = useState(appFromUrl);
  const [apps, setApps] = useState([]);
  const [session, setSession] = useState(null);
  const [status, setStatus] = useState('Checking SSO session...');
  const [sessions, setSessions] = useState([]);
  const [providers, setProviders] = useState([]);
  // Result of an OIDC redirect (?login=GOOGLE or ?error=...), shown once then removed from the URL.
  const [oidcResult] = useState(() => {
    const q = new URLSearchParams(window.location.search);
    const r = q.get('error') ? `OIDC login failed: ${q.get('error')}` : q.get('login') ? `Logged in with ${q.get('login')}` : null;
    if (r) window.history.replaceState(null, '', `?app=${q.get('app') || 'APP_A'}`);
    return r;
  });

  const checkSession = useCallback(async () => {
    const r = await api.session(appCode);
    if (r.ok) {
      setSession(r.data);
      setStatus(oidcResult ?? `SSO session reused for ${appCode} (no password needed)`);
    } else {
      setSession(r.status === 403 ? r.data : null);
      setStatus((oidcResult ? `${oidcResult}. ` : '') + r.data.error + (r.data.reason ? ` (${r.data.reason})` : ''));
    }
  }, [appCode, oidcResult]);

  useEffect(() => {
    api.apps().then((r) => r.ok && setApps(r.data));
    api.oidcProviders().then((r) => r.ok && setProviders(r.data));
  }, []);
  useEffect(() => {
    checkSession();
  }, [checkSession]);

  const switchApp = (code) => {
    window.history.replaceState(null, '', `?app=${code}`);
    setAppCode(code);
  };

  const onAuth = (r, verb) => {
    if (r.ok) {
      setSession(r.data);
      setStatus(`${verb} succeeded`);
    } else {
      setStatus(r.data.error ?? `${verb} failed`);
    }
  };

  const logout = async (scope) => {
    await api.logout(appCode, scope);
    setSessions([]);
    await checkSession();
  };

  const loadSessions = async () => {
    const r = await api.mySessions();
    if (r.ok) setSessions(r.data);
  };

  return (
    <div className="page">
      <header>
        <h1>Auth test</h1>
        <label>
          Application:{' '}
          <select value={appCode} onChange={(e) => switchApp(e.target.value)}>
            {apps.length === 0 && <option value={appCode}>{appCode}</option>}
            {apps.map((a) => (
              <option key={a.APP_CODE} value={a.APP_CODE}>
                {a.NAME} ({a.APP_CODE})
              </option>
            ))}
          </select>
        </label>
      </header>

      <p className="status">{status}</p>

      {session?.user ? (
        <section className="card">
          <h2>Signed in</h2>
          <table>
            <tbody>
              <tr><th>Email</th><td>{session.user.email}</td></tr>
              <tr><th>Name</th><td>{session.user.displayName ?? '-'}</td></tr>
              <tr><th>User ID</th><td>{session.user.userId}</td></tr>
              <tr><th>Provider</th><td>{session.provider}</td></tr>
              <tr><th>Browser session</th><td>{session.browserSession.id}</td></tr>
              <tr><th>Expires</th><td>{session.browserSession.expiresAt}</td></tr>
              <tr><th>App session</th><td>{session.appSession ? `${session.appSession.id} (${session.appSession.appCode}, role ${session.appSession.role})` : 'No access to this app'}</td></tr>
            </tbody>
          </table>
          <div className="row">
            <button onClick={checkSession}>Re-check SSO</button>
            <button onClick={loadSessions}>My sessions</button>
            <button onClick={() => logout('app')}>Logout from this app</button>
            <button onClick={() => logout('all')}>Logout everywhere (this browser)</button>
          </div>
          {sessions.length > 0 && (
            <ul>
              {sessions.map((s) => (
                <li key={s.BROWSER_SESSION_ID}>
                  {s.CURRENT ? <b>current</b> : 'other'} - {s.PROVIDER_CODE} - {s.IP_ADDRESS} - last seen {s.LAST_SEEN_AT}
                  <br />
                  <small>{s.USER_AGENT}</small>
                </li>
              ))}
            </ul>
          )}
        </section>
      ) : (
        <>
          <div className="row">
            <AuthForm title="Login" appCode={appCode} onSubmit={async (f) => onAuth(await api.login(f), 'Login')} />
            <AuthForm title="Register" register appCode={appCode} onSubmit={async (f) => onAuth(await api.register(f), 'Registration')} />
          </div>
          <section className="card">
            <h2>Or continue with</h2>
            {providers.length === 0 ? (
              <small>No OIDC providers configured (set OIDC_&lt;PROVIDER&gt;_CLIENT_ID in server/.env).</small>
            ) : (
              <div className="row">
                {providers.map((p) => (
                  <button key={p.PROVIDER_CODE} onClick={() => (window.location.href = api.oidcStartUrl(p.PROVIDER_CODE, appCode))}>
                    {p.NAME}
                  </button>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}

function AuthForm({ title, register, appCode, onSubmit }) {
  const [form, setForm] = useState({ email: '', password: '', displayName: '' });
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      await onSubmit({ ...form, app: appCode });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="card" onSubmit={submit}>
      <h2>{title}</h2>
      <input type="email" placeholder="Email" value={form.email} onChange={set('email')} required />
      <input type="password" placeholder="Password" value={form.password} onChange={set('password')} required minLength={register ? 8 : undefined} />
      {register && <input placeholder="Display name" value={form.displayName} onChange={set('displayName')} />}
      <button disabled={busy}>{busy ? '...' : title}</button>
    </form>
  );
}
