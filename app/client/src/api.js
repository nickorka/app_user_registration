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

// All calls go to this app's own backend (server.js); it talks to the auth service.
export const api = {
  me: () => request('GET', '/app/me'),
  apps: () => request('GET', '/app/apps'),
  logout: (scope) => request('POST', '/app/logout', { scope }),
  loginUrl: () => `/app/login?returnTo=${encodeURIComponent(window.location.pathname)}`,
};
