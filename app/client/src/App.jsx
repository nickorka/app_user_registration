import { useEffect, useState } from 'react';
import { api } from './api.js';

export default function App() {
  const [me, setMe] = useState(null);
  const [appCode, setAppCode] = useState('');
  const [apps, setApps] = useState([]);
  const [loading, setLoading] = useState(true);
  // Error from the login round trip (?error=...), shown once then removed from the URL.
  const [error] = useState(() => {
    const e = new URLSearchParams(window.location.search).get('error');
    if (e) window.history.replaceState(null, '', window.location.pathname);
    return e;
  });

  useEffect(() => {
    api.me().then((r) => {
      if (r.ok) {
        setMe(r.data);
        setAppCode(r.data.app_code);
      } else {
        setAppCode(r.data.app_code ?? '');
      }
      setLoading(false);
    });
    api.apps().then((r) => r.ok && setApps(r.data));
  }, []);

  const logout = async (scope) => {
    const r = await api.logout(scope);
    window.location.href = r.data.redirect ?? '/';
  };

  const others = apps.filter((a) => a.APP_CODE !== appCode && a.BASE_URL);
  const current = apps.find((a) => a.APP_CODE === appCode);

  return (
    <div className="page">
      <header>
        <h1>{current?.NAME ?? appCode ?? 'App'}</h1>
        {others.length > 0 && (
          <nav className="row">
            Other apps:
            {others.map((a) => (
              <a key={a.APP_CODE} href={a.BASE_URL}>{a.NAME}</a>
            ))}
          </nav>
        )}
      </header>

      {error && <p className="status">Login failed: {error}</p>}

      {loading ? (
        <p>Loading...</p>
      ) : me ? (
        <section className="card">
          <h2>Signed in</h2>
          <table>
            <tbody>
              <tr><th>Email</th><td>{me.user.email}</td></tr>
              <tr><th>Name</th><td>{me.user.display_name ?? '-'}</td></tr>
              <tr><th>User ID</th><td>{me.user.user_id}</td></tr>
              <tr><th>Provider</th><td>{me.provider}</td></tr>
              <tr><th>App role</th><td>{me.app_role}</td></tr>
              <tr><th>App session</th><td>{me.app_session_id}</td></tr>
              <tr><th>Expires</th><td>{me.expires_at}</td></tr>
            </tbody>
          </table>
          <div className="row">
            <button onClick={() => logout('app')}>Logout from this app</button>
            <button onClick={() => logout('all')}>Logout everywhere (this browser)</button>
          </div>
        </section>
      ) : (
        <section className="card">
          <h2>Not signed in</h2>
          <p>
            Sign in goes through the central auth service. If you are already signed in to another app in this browser,
            you come straight back without a password.
          </p>
          <div className="row">
            <button onClick={() => (window.location.href = api.loginUrl())}>Sign in</button>
          </div>
        </section>
      )}
    </div>
  );
}
