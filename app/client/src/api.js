async function request(method, url, body) {
  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

export const api = {
  apps: () => request('GET', '/api/apps'),
  session: (app) => request('GET', `/api/session?app=${encodeURIComponent(app)}`),
  register: (body) => request('POST', '/api/register', body),
  login: (body) => request('POST', '/api/login', body),
  logout: (app, scope) => request('POST', '/api/logout', { app, scope }),
  oidcProviders: () => request('GET', '/api/oidc/providers'),
  oidcStartUrl: (provider, app) =>
    `/api/oidc/${provider.toLowerCase()}/start?app=${encodeURIComponent(app)}&returnTo=${encodeURIComponent(window.location.origin + '/?app=' + app)}`,
  mySessions: () => request('GET', '/api/my-sessions'),
};
