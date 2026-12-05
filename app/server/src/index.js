// Central auth service. Runs on its own origin (PUBLIC_URL); the SSO cookie lives only here.
// Apps (each with its own backend) send the browser to /authorize, get a one-time code back on their
// redirect_uri, and exchange it server-to-server at /token for an app session.
import 'dotenv/config';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import { query, one } from './db.js';
import { registerOidcRoutes } from './oidc.js';

// Empty values in .env fall back to the default.
const env = (k, d) => process.env[k] || d;
const SESSION_HOURS = Number(env('SESSION_HOURS', 12));
const IDLE_TIMEOUT = Number(env('IDLE_TIMEOUT_MINUTES', 30));
const MAX_FAILED = Number(env('MAX_FAILED_ATTEMPTS', 5));
const LOCKOUT_MIN = Number(env('LOCKOUT_MINUTES', 15));
const AUTO_GRANT = env('AUTO_GRANT_ACCESS', 'false') === 'true';
const SECURE = env('COOKIE_SECURE', 'false') === 'true';
const CODE_TTL_SECONDS = 60;

const SSO_COOKIE = 'sso_token';
const DEVICE_COOKIE = 'device_id';
// Marks that the user just logged in, so /authorize records LOGIN rather than SSO_REUSE.
const FLASH_COOKIE = 'just_logged_in';
const cookieOpts = { httpOnly: true, sameSite: 'lax', secure: SECURE, path: '/' };
const flashOpts = { ...cookieOpts, path: '/authorize' }; // no maxAge here: clearCookie must not get one

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const normEmail = (e) => String(e ?? '').trim().toLowerCase();
const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

const app = express();
// Browsers connect directly; set TRUST_PROXY=1 only behind a reverse proxy.
app.set('trust proxy', Number(env('TRUST_PROXY', 0)));
app.use(express.json());
app.use(express.urlencoded({ extended: false })); // Apple OIDC form_post callback
app.use(cookieParser());

// Long-lived random device id cookie; part of the device fingerprint.
app.use((req, res, next) => {
  // Cross-site OIDC form_post carries no Lax cookies; don't mint a new device id there (it re-issues as GET).
  if (req.method === 'POST' && /^\/api\/oidc\/[^/]+\/callback$/.test(req.path)) return next();
  let id = req.cookies[DEVICE_COOKIE];
  if (!id || !/^[a-f0-9]{32}$/.test(id)) {
    id = crypto.randomBytes(16).toString('hex');
    res.cookie(DEVICE_COOKIE, id, { ...cookieOpts, maxAge: 400 * 24 * 3600 * 1000 });
  }
  req.deviceId = id;
  next();
});

function fingerprint(req) {
  const ua = req.get('user-agent') ?? '';
  return sha256(`${req.deviceId}|${ua}`);
}
const clientInfo = (req) => ({ ip: req.ip ?? null, ua: (req.get('user-agent') ?? '').slice(0, 1000) });

async function audit(req, type, { userId = null, appId = null, browserSessionId = null, provider = null, details = null } = {}) {
  const { ip, ua } = clientInfo(req);
  await query(
    `INSERT INTO APPS.USERS.AUTH_EVENTS
       (EVENT_TYPE, USER_ID, APP_ID, BROWSER_SESSION_ID, PROVIDER_CODE, IP_ADDRESS, USER_AGENT, DETAILS)
     SELECT ?, ?, ?, ?, ?, ?, ?, PARSE_JSON(?)`,
    [type, userId, appId, browserSessionId, provider, ip, ua, details ? JSON.stringify(details) : null]
  );
}

async function getApp(appCode) {
  return one(
    `SELECT APP_ID, APP_CODE, NAME, BASE_URL FROM APPS.USERS.APPLICATIONS WHERE APP_CODE = ? AND IS_ACTIVE`,
    [String(appCode ?? '')]
  );
}

// True when uri has the same origin as base and its path is under base's path (open-redirect protection).
function isUnderBase(base, uri) {
  try {
    const b = new URL(base);
    const u = new URL(uri);
    const basePath = b.pathname.replace(/\/?$/, '/');
    return u.origin === b.origin && (u.pathname + '/').startsWith(basePath);
  } catch {
    return false;
  }
}

function withParams(uri, params) {
  const url = new URL(uri);
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  return url.href;
}

// Validates client_id / redirect_uri / state of an authorize request.
async function validateAuthz(q) {
  const appRow = await getApp(q.client_id);
  if (!appRow) return { error: 'Unknown or inactive client_id' };
  const redirectUri = String(q.redirect_uri ?? '');
  if (!appRow.BASE_URL || !isUnderBase(appRow.BASE_URL, redirectUri)) {
    return { error: 'redirect_uri is not under the application BASE_URL' };
  }
  const state = String(q.state ?? '');
  if (!state || state.length > 200) return { error: 'state is required' };
  const qs = new URLSearchParams({ client_id: appRow.APP_CODE, redirect_uri: redirectUri, state }).toString();
  return { appRow, redirectUri, state, query: qs };
}

const setJustLoggedIn = (res) => res.cookie(FLASH_COOKIE, '1', { ...flashOpts, maxAge: 2 * 60 * 1000 });

// Creates a browser SSO session and sets the token cookie.
async function startBrowserSession(req, res, userId, identityId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const id = crypto.randomUUID();
  const { ip, ua } = clientInfo(req);
  await query(
    `INSERT INTO APPS.USERS.BROWSER_SESSIONS
       (BROWSER_SESSION_ID, USER_ID, IDENTITY_ID, SESSION_TOKEN_HASH, DEVICE_FINGERPRINT_HASH,
        USER_AGENT, IP_ADDRESS, IDLE_TIMEOUT_MINUTES, EXPIRES_AT)
     SELECT ?, ?, ?, ?, ?, ?, ?, ?, DATEADD(HOUR, ?, CURRENT_TIMESTAMP())`,
    [id, userId, identityId, sha256(token), fingerprint(req), ua, ip, IDLE_TIMEOUT, SESSION_HOURS]
  );
  res.cookie(SSO_COOKIE, token, { ...cookieOpts, maxAge: SESSION_HOURS * 3600 * 1000 });
  return id;
}

// Resolves the SSO cookie against V_ACTIVE_BROWSER_SESSIONS (token hash AND fingerprint).
async function currentBrowserSession(req) {
  const token = req.cookies[SSO_COOKIE];
  if (!token) return { session: null, reason: 'NO_COOKIE' };
  const session = await one(
    `SELECT * FROM APPS.USERS.V_ACTIVE_BROWSER_SESSIONS
     WHERE SESSION_TOKEN_HASH = ? AND DEVICE_FINGERPRINT_HASH = ?`,
    [sha256(token), fingerprint(req)]
  );
  if (session) return { session };
  const raw = await one(
    `SELECT BROWSER_SESSION_ID, USER_ID, DEVICE_FINGERPRINT_HASH FROM APPS.USERS.BROWSER_SESSIONS
     WHERE SESSION_TOKEN_HASH = ? AND REVOKED_AT IS NULL`,
    [sha256(token)]
  );
  // Token valid but fingerprint differs => stolen cookie / other browser: revoke it.
  if (raw && raw.DEVICE_FINGERPRINT_HASH !== fingerprint(req)) {
    await query(
      `UPDATE APPS.USERS.BROWSER_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP(), REVOKE_REASON = 'FINGERPRINT_MISMATCH'
       WHERE BROWSER_SESSION_ID = ?`,
      [raw.BROWSER_SESSION_ID]
    );
    return { session: null, reason: 'FINGERPRINT_MISMATCH', userId: raw.USER_ID, browserSessionId: raw.BROWSER_SESSION_ID };
  }
  return { session: null, reason: 'EXPIRED_OR_REVOKED', userId: raw?.USER_ID, browserSessionId: raw?.BROWSER_SESSION_ID };
}

// Issues (or reuses) an APP_SESSIONS row for the app under the browser session. Returns null without access.
async function ensureAppSession(bs, appRow) {
  let access = await one(
    `SELECT APP_ROLE FROM APPS.USERS.USER_APP_ACCESS WHERE USER_ID = ? AND APP_ID = ? AND REVOKED_AT IS NULL`,
    [bs.USER_ID, appRow.APP_ID]
  );
  if (!access && AUTO_GRANT) {
    const existing = await one(
      `SELECT 1 AS X FROM APPS.USERS.USER_APP_ACCESS WHERE USER_ID = ? AND APP_ID = ?`,
      [bs.USER_ID, appRow.APP_ID]
    );
    if (!existing) {
      await query(`INSERT INTO APPS.USERS.USER_APP_ACCESS (USER_ID, APP_ID) VALUES (?, ?)`, [bs.USER_ID, appRow.APP_ID]);
      access = { APP_ROLE: 'USER' };
    }
  }
  if (!access) return null;

  let appSession = await one(
    `SELECT * FROM APPS.USERS.V_USER_APP_SESSIONS WHERE BROWSER_SESSION_ID = ? AND APP_ID = ?
     ORDER BY CREATED_AT DESC LIMIT 1`,
    [bs.BROWSER_SESSION_ID, appRow.APP_ID]
  );
  if (!appSession) {
    const id = crypto.randomUUID();
    await query(
      `INSERT INTO APPS.USERS.APP_SESSIONS (APP_SESSION_ID, BROWSER_SESSION_ID, APP_ID, EXPIRES_AT)
       SELECT ?, BROWSER_SESSION_ID, ?, EXPIRES_AT FROM APPS.USERS.BROWSER_SESSIONS WHERE BROWSER_SESSION_ID = ?`,
      [id, appRow.APP_ID, bs.BROWSER_SESSION_ID]
    );
    appSession = await one(`SELECT * FROM APPS.USERS.V_USER_APP_SESSIONS WHERE APP_SESSION_ID = ?`, [id]);
  }
  await touchSessions(appSession.APP_SESSION_ID, bs.BROWSER_SESSION_ID);
  return appSession;
}

// Bumps app session activity and (throttled to once a minute) the parent browser session's idle timer.
async function touchSessions(appSessionId, browserSessionId) {
  await query(`UPDATE APPS.USERS.APP_SESSIONS SET LAST_SEEN_AT = CURRENT_TIMESTAMP() WHERE APP_SESSION_ID = ?`, [appSessionId]);
  await query(
    `UPDATE APPS.USERS.BROWSER_SESSIONS SET LAST_SEEN_AT = CURRENT_TIMESTAMP()
     WHERE BROWSER_SESSION_ID = ? AND LAST_SEEN_AT < DATEADD(MINUTE, -1, CURRENT_TIMESTAMP())`,
    [browserSessionId]
  );
}

// Authenticates an app backend by client_id + client_secret (JSON body) against APPLICATIONS.CLIENT_SECRET_HASH.
async function authenticateClient(req) {
  const id = String(req.body?.client_id ?? '');
  const secret = String(req.body?.client_secret ?? '');
  if (!id || !secret) return null;
  const row = await one(
    `SELECT APP_ID, APP_CODE, CLIENT_SECRET_HASH FROM APPS.USERS.APPLICATIONS WHERE APP_CODE = ? AND IS_ACTIVE`,
    [id]
  );
  if (!row?.CLIENT_SECRET_HASH) return null;
  const a = Buffer.from(sha256(secret));
  const b = Buffer.from(String(row.CLIENT_SECRET_HASH).toLowerCase());
  return a.length === b.length && crypto.timingSafeEqual(a, b) ? row : null;
}

// Active app session of this app with its user, or null.
async function appSessionInfo(appSessionId, appId) {
  const s = await one(
    `SELECT A.APP_SESSION_ID, A.BROWSER_SESSION_ID, A.USER_ID, A.EMAIL, A.APP_CODE, A.APP_ROLE, A.EXPIRES_AT,
            B.DISPLAY_NAME, B.PROVIDER_CODE
     FROM APPS.USERS.V_USER_APP_SESSIONS A
     JOIN APPS.USERS.V_ACTIVE_BROWSER_SESSIONS B ON B.BROWSER_SESSION_ID = A.BROWSER_SESSION_ID
     WHERE A.APP_SESSION_ID = ? AND A.APP_ID = ?`,
    [String(appSessionId ?? ''), appId]
  );
  return s && {
    active: true,
    app_session_id: s.APP_SESSION_ID,
    browser_session_id: s.BROWSER_SESSION_ID,
    app_code: s.APP_CODE,
    app_role: s.APP_ROLE,
    provider: s.PROVIDER_CODE,
    expires_at: s.EXPIRES_AT,
    user: { user_id: s.USER_ID, email: s.EMAIL, display_name: s.DISPLAY_NAME },
  };
}

const h = (fn) => (req, res, next) => fn(req, res).catch(next);
const rowsUpdated = (r) => Number(r[0]?.['number of rows updated'] ?? 0);

// ---------- Browser-facing pages ----------

app.get('/', (_req, res) => res.type('text').send('Auth service. Apps start login at /authorize.'));
app.get('/login', (_req, res) => res.sendFile(path.join(publicDir, 'login.html')));

// Entry point for every app: reuses the SSO session or sends the user to /login, then returns a code.
app.get('/authorize', h(async (req, res) => {
  const a = await validateAuthz(req.query);
  if (a.error) return res.status(400).type('text').send(a.error); // never redirect to an unvalidated URI

  const { session: bs, reason, userId, browserSessionId } = await currentBrowserSession(req);
  if (!bs) {
    if (reason !== 'NO_COOKIE') {
      await audit(req, 'RELOGIN_REQUIRED', { userId, appId: a.appRow.APP_ID, browserSessionId, details: { reason } });
      res.clearCookie(SSO_COOKIE, cookieOpts);
    }
    return res.redirect(`/login?${a.query}`);
  }

  const appSession = await ensureAppSession(bs, a.appRow);
  if (!appSession) return res.redirect(withParams(a.redirectUri, { error: 'access_denied', state: a.state }));

  if (req.cookies[FLASH_COOKIE]) {
    res.clearCookie(FLASH_COOKIE, flashOpts);
  } else {
    await audit(req, 'SSO_REUSE', { userId: bs.USER_ID, appId: a.appRow.APP_ID, browserSessionId: bs.BROWSER_SESSION_ID, provider: bs.PROVIDER_CODE });
  }

  const code = crypto.randomBytes(32).toString('base64url');
  await query(
    `INSERT INTO APPS.USERS.AUTH_CODES (CODE_HASH, APP_SESSION_ID, APP_ID, REDIRECT_URI, EXPIRES_AT)
     SELECT ?, ?, ?, ?, DATEADD(SECOND, ?, CURRENT_TIMESTAMP())`,
    [sha256(code), appSession.APP_SESSION_ID, a.appRow.APP_ID, a.redirectUri, CODE_TTL_SECONDS]
  );
  res.redirect(withParams(a.redirectUri, { code, state: a.state }));
}));

// Global logout: ends SSO for every app in this browser.
app.get('/logout', h(async (req, res) => {
  const { session: bs } = await currentBrowserSession(req);
  const appRow = await getApp(req.query.client_id);
  if (bs) {
    await query(
      `UPDATE APPS.USERS.BROWSER_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP(), REVOKE_REASON = 'LOGOUT' WHERE BROWSER_SESSION_ID = ?`,
      [bs.BROWSER_SESSION_ID]
    );
    await query(
      `UPDATE APPS.USERS.APP_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP() WHERE BROWSER_SESSION_ID = ? AND REVOKED_AT IS NULL`,
      [bs.BROWSER_SESSION_ID]
    );
    await audit(req, 'LOGOUT', { userId: bs.USER_ID, appId: appRow?.APP_ID, browserSessionId: bs.BROWSER_SESSION_ID, details: { scope: 'all' } });
  }
  res.clearCookie(SSO_COOKIE, cookieOpts);
  const back = String(req.query.post_logout_redirect_uri ?? '');
  if (appRow?.BASE_URL && isUnderBase(appRow.BASE_URL, back)) return res.redirect(back);
  res.type('text').send('Signed out of all applications in this browser.');
}));

// ---------- JSON API used by the login page ----------

app.get('/api/client', h(async (req, res) => {
  const a = await validateAuthz(req.query);
  if (a.error) return res.status(400).json({ error: a.error });
  res.json({ app_code: a.appRow.APP_CODE, name: a.appRow.NAME });
}));

app.get('/api/apps', h(async (_req, res) => {
  res.json(await query(`SELECT APP_CODE, NAME, BASE_URL FROM APPS.USERS.APPLICATIONS WHERE IS_ACTIVE ORDER BY NAME`));
}));

app.post('/api/register', h(async (req, res) => {
  const email = normEmail(req.body.email);
  const { password, displayName } = req.body;
  const a = await validateAuthz(req.body);
  if (a.error) return res.status(400).json({ error: a.error });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Invalid email' });
  if (typeof password !== 'string' || password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });

  // Uniqueness is not enforced by Snowflake; check before insert.
  if (await one(`SELECT 1 AS X FROM APPS.USERS.USERS WHERE EMAIL = ?`, [email])) {
    return res.status(409).json({ error: 'Email already registered' });
  }
  const userId = crypto.randomUUID();
  const identityId = crypto.randomUUID();
  const hash = await bcrypt.hash(password, 12);
  await query(`INSERT INTO APPS.USERS.USERS (USER_ID, EMAIL, DISPLAY_NAME, LAST_LOGIN_AT) SELECT ?, ?, ?, CURRENT_TIMESTAMP()`, [
    userId, email, displayName || null,
  ]);
  await query(
    `INSERT INTO APPS.USERS.USER_IDENTITIES (IDENTITY_ID, USER_ID, PROVIDER_CODE, PROVIDER_SUBJECT, PROVIDER_EMAIL, LAST_USED_AT)
     SELECT ?, ?, 'LOCAL', ?, ?, CURRENT_TIMESTAMP()`,
    [identityId, userId, userId, email]
  );
  await query(`INSERT INTO APPS.USERS.USER_PASSWORDS (USER_ID, PASSWORD_HASH, HASH_ALGORITHM) VALUES (?, ?, 'BCRYPT')`, [userId, hash]);
  await query(`INSERT INTO APPS.USERS.USER_APP_ACCESS (USER_ID, APP_ID) VALUES (?, ?)`, [userId, a.appRow.APP_ID]);

  const bsId = await startBrowserSession(req, res, userId, identityId);
  setJustLoggedIn(res);
  await audit(req, 'REGISTER', { userId, appId: a.appRow.APP_ID, browserSessionId: bsId, provider: 'LOCAL' });
  res.status(201).json({ next: `/authorize?${a.query}` });
}));

app.post('/api/login', h(async (req, res) => {
  const email = normEmail(req.body.email);
  const password = String(req.body.password ?? '');
  const a = await validateAuthz(req.body);
  if (a.error) return res.status(400).json({ error: a.error });
  const fail = async (userId, reason, status = 401) => {
    await audit(req, 'LOGIN_FAILED', { userId, appId: a.appRow.APP_ID, provider: 'LOCAL', details: { reason } });
    return res.status(status).json({ error: status === 423 ? 'Account temporarily locked' : 'Invalid email or password' });
  };

  const u = await one(
    `SELECT U.USER_ID, U.STATUS, P.PASSWORD_HASH,
            (P.LOCKED_UNTIL IS NOT NULL AND P.LOCKED_UNTIL > CURRENT_TIMESTAMP()) AS IS_LOCKED,
            I.IDENTITY_ID
     FROM APPS.USERS.USERS U
     JOIN APPS.USERS.USER_PASSWORDS P ON P.USER_ID = U.USER_ID
     JOIN APPS.USERS.USER_IDENTITIES I ON I.USER_ID = U.USER_ID AND I.PROVIDER_CODE = 'LOCAL' AND I.UNLINKED_AT IS NULL
     WHERE U.EMAIL = ?`,
    [email]
  );
  if (!u) return fail(null, 'UNKNOWN_EMAIL');
  if (u.STATUS !== 'ACTIVE') return fail(u.USER_ID, `USER_${u.STATUS}`);
  if (u.IS_LOCKED) return fail(u.USER_ID, 'PASSWORD_LOCKOUT', 423);

  if (!(await bcrypt.compare(password, u.PASSWORD_HASH))) {
    await query(
      `UPDATE APPS.USERS.USER_PASSWORDS
       SET FAILED_ATTEMPTS = FAILED_ATTEMPTS + 1,
           LOCKED_UNTIL = IFF(FAILED_ATTEMPTS + 1 >= ?, DATEADD(MINUTE, ?, CURRENT_TIMESTAMP()), LOCKED_UNTIL)
       WHERE USER_ID = ?`,
      [MAX_FAILED, LOCKOUT_MIN, u.USER_ID]
    );
    return fail(u.USER_ID, 'WRONG_PASSWORD');
  }

  await query(`UPDATE APPS.USERS.USER_PASSWORDS SET FAILED_ATTEMPTS = 0, LOCKED_UNTIL = NULL WHERE USER_ID = ?`, [u.USER_ID]);
  await query(`UPDATE APPS.USERS.USERS SET LAST_LOGIN_AT = CURRENT_TIMESTAMP(), UPDATED_AT = CURRENT_TIMESTAMP() WHERE USER_ID = ?`, [u.USER_ID]);
  await query(`UPDATE APPS.USERS.USER_IDENTITIES SET LAST_USED_AT = CURRENT_TIMESTAMP() WHERE IDENTITY_ID = ?`, [u.IDENTITY_ID]);

  const bsId = await startBrowserSession(req, res, u.USER_ID, u.IDENTITY_ID);
  setJustLoggedIn(res);
  await audit(req, 'LOGIN', { userId: u.USER_ID, appId: a.appRow.APP_ID, browserSessionId: bsId, provider: 'LOCAL' });
  res.json({ next: `/authorize?${a.query}` });
}));

// ---------- Server-to-server API for app backends (client_id + client_secret) ----------

// Exchanges a one-time code for the app session.
app.post('/token', h(async (req, res) => {
  const client = await authenticateClient(req);
  if (!client) return res.status(401).json({ error: 'invalid_client' });
  const codeHash = sha256(String(req.body.code ?? ''));
  // Atomic single use: only one exchange can flip USED_AT.
  const upd = await query(
    `UPDATE APPS.USERS.AUTH_CODES SET USED_AT = CURRENT_TIMESTAMP()
     WHERE CODE_HASH = ? AND APP_ID = ? AND REDIRECT_URI = ? AND USED_AT IS NULL AND EXPIRES_AT > CURRENT_TIMESTAMP()`,
    [codeHash, client.APP_ID, String(req.body.redirect_uri ?? '')]
  );
  if (rowsUpdated(upd) !== 1) return res.status(400).json({ error: 'invalid_grant' });
  const row = await one(`SELECT APP_SESSION_ID FROM APPS.USERS.AUTH_CODES WHERE CODE_HASH = ?`, [codeHash]);
  const info = await appSessionInfo(row?.APP_SESSION_ID, client.APP_ID);
  if (!info) return res.status(400).json({ error: 'invalid_grant' });
  res.json(info);
}));

// Validates an app session (called by the app backend on its requests) and records activity.
app.post('/introspect', h(async (req, res) => {
  const client = await authenticateClient(req);
  if (!client) return res.status(401).json({ error: 'invalid_client' });
  const info = await appSessionInfo(req.body.app_session_id, client.APP_ID);
  if (!info) return res.json({ active: false });
  await touchSessions(info.app_session_id, info.browser_session_id);
  res.json(info);
}));

// Logout from one app only; the SSO session stays.
app.post('/revoke', h(async (req, res) => {
  const client = await authenticateClient(req);
  if (!client) return res.status(401).json({ error: 'invalid_client' });
  const id = String(req.body.app_session_id ?? '');
  const s = await one(
    `SELECT A.BROWSER_SESSION_ID, B.USER_ID FROM APPS.USERS.APP_SESSIONS A
     JOIN APPS.USERS.BROWSER_SESSIONS B ON B.BROWSER_SESSION_ID = A.BROWSER_SESSION_ID
     WHERE A.APP_SESSION_ID = ? AND A.APP_ID = ? AND A.REVOKED_AT IS NULL`,
    [id, client.APP_ID]
  );
  if (s) {
    await query(`UPDATE APPS.USERS.APP_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP() WHERE APP_SESSION_ID = ?`, [id]);
    await audit(req, 'LOGOUT', { userId: s.USER_ID, appId: client.APP_ID, browserSessionId: s.BROWSER_SESSION_ID, details: { scope: 'app' } });
  }
  res.json({ ok: true });
}));

registerOidcRoutes(app, { h, validateAuthz, audit, startBrowserSession, setJustLoggedIn });

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal error' });
});

const port = Number(env('PORT', 3001));
const host = env('HOST', '0.0.0.0');
app.listen(port, host, () => console.log(`Auth service on http://${host}:${port} (public URL ${env('PUBLIC_URL', 'http://localhost:3001')})`));
