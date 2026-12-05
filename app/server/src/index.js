import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import { query, one } from './db.js';
import { registerOidcRoutes } from './oidc.js';

const env = (k, d) => process.env[k] ?? d;
const SESSION_HOURS = Number(env('SESSION_HOURS', 12));
const IDLE_TIMEOUT = Number(env('IDLE_TIMEOUT_MINUTES', 30));
const MAX_FAILED = Number(env('MAX_FAILED_ATTEMPTS', 5));
const LOCKOUT_MIN = Number(env('LOCKOUT_MINUTES', 15));
const AUTO_GRANT = env('AUTO_GRANT_ACCESS', 'false') === 'true';
const SECURE = env('COOKIE_SECURE', 'false') === 'true';

const SSO_COOKIE = 'sso_token';
const DEVICE_COOKIE = 'device_id';
const cookieOpts = { httpOnly: true, sameSite: 'lax', secure: SECURE, path: '/' };

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const normEmail = (e) => String(e ?? '').trim().toLowerCase();

const app = express();
// Hops to trust for X-Forwarded-For (1 = the Vite proxy / reverse proxy), so req.ip is the browser's IP.
app.set('trust proxy', Number(env('TRUST_PROXY', 1)));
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
  // Token valid but fingerprint differs => stolen cookie / other browser: revoke it.
  const raw = await one(
    `SELECT BROWSER_SESSION_ID, USER_ID FROM APPS.USERS.BROWSER_SESSIONS
     WHERE SESSION_TOKEN_HASH = ? AND REVOKED_AT IS NULL`,
    [sha256(token)]
  );
  if (raw) {
    const mismatch = await one(
      `SELECT 1 AS X FROM APPS.USERS.BROWSER_SESSIONS
       WHERE BROWSER_SESSION_ID = ? AND DEVICE_FINGERPRINT_HASH <> ?`,
      [raw.BROWSER_SESSION_ID, fingerprint(req)]
    );
    if (mismatch) {
      await query(
        `UPDATE APPS.USERS.BROWSER_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP(), REVOKE_REASON = 'FINGERPRINT_MISMATCH'
         WHERE BROWSER_SESSION_ID = ?`,
        [raw.BROWSER_SESSION_ID]
      );
      return { session: null, reason: 'FINGERPRINT_MISMATCH', userId: raw.USER_ID, browserSessionId: raw.BROWSER_SESSION_ID };
    }
  }
  return { session: null, reason: 'EXPIRED_OR_REVOKED', userId: raw?.USER_ID, browserSessionId: raw?.BROWSER_SESSION_ID };
}

// Issues (or reuses) an APP_SESSIONS row for the app under the browser session.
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
  } else {
    await query(`UPDATE APPS.USERS.APP_SESSIONS SET LAST_SEEN_AT = CURRENT_TIMESTAMP() WHERE APP_SESSION_ID = ?`, [
      appSession.APP_SESSION_ID,
    ]);
  }
  // Throttled bump of the parent session's idle timer.
  await query(
    `UPDATE APPS.USERS.BROWSER_SESSIONS SET LAST_SEEN_AT = CURRENT_TIMESTAMP()
     WHERE BROWSER_SESSION_ID = ? AND LAST_SEEN_AT < DATEADD(MINUTE, -1, CURRENT_TIMESTAMP())`,
    [bs.BROWSER_SESSION_ID]
  );
  return appSession;
}

const sessionPayload = (bs, appSession) => ({
  user: { userId: bs.USER_ID, email: bs.EMAIL, displayName: bs.DISPLAY_NAME },
  provider: bs.PROVIDER_CODE,
  browserSession: { id: bs.BROWSER_SESSION_ID, createdAt: bs.CREATED_AT, expiresAt: bs.EXPIRES_AT },
  appSession: appSession && {
    id: appSession.APP_SESSION_ID,
    appCode: appSession.APP_CODE,
    role: appSession.APP_ROLE,
    expiresAt: appSession.EXPIRES_AT,
  },
});

const h = (fn) => (req, res, next) => fn(req, res).catch(next);

app.get('/api/apps', h(async (_req, res) => {
  res.json(await query(`SELECT APP_CODE, NAME, BASE_URL FROM APPS.USERS.APPLICATIONS WHERE IS_ACTIVE ORDER BY NAME`));
}));

app.get('/api/providers', h(async (_req, res) => {
  res.json(await query(`SELECT PROVIDER_CODE, PROVIDER_TYPE, NAME FROM APPS.USERS.IDENTITY_PROVIDERS WHERE IS_ACTIVE ORDER BY PROVIDER_CODE`));
}));

app.post('/api/register', h(async (req, res) => {
  const email = normEmail(req.body.email);
  const { password, displayName } = req.body;
  const appRow = await getApp(req.body.app);
  if (!appRow) return res.status(400).json({ error: 'Unknown or inactive application' });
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
  await query(`INSERT INTO APPS.USERS.USER_APP_ACCESS (USER_ID, APP_ID) VALUES (?, ?)`, [userId, appRow.APP_ID]);

  const bsId = await startBrowserSession(req, res, userId, identityId);
  await audit(req, 'REGISTER', { userId, appId: appRow.APP_ID, browserSessionId: bsId, provider: 'LOCAL' });
  const bs = await one(`SELECT * FROM APPS.USERS.V_ACTIVE_BROWSER_SESSIONS WHERE BROWSER_SESSION_ID = ?`, [bsId]);
  res.status(201).json(sessionPayload(bs, await ensureAppSession(bs, appRow)));
}));

app.post('/api/login', h(async (req, res) => {
  const email = normEmail(req.body.email);
  const password = String(req.body.password ?? '');
  const appRow = await getApp(req.body.app);
  if (!appRow) return res.status(400).json({ error: 'Unknown or inactive application' });
  const fail = async (userId, reason, status = 401) => {
    await audit(req, 'LOGIN_FAILED', { userId, appId: appRow.APP_ID, provider: 'LOCAL', details: { reason } });
    return res.status(status).json({ error: status === 423 ? 'Account temporarily locked' : 'Invalid email or password' });
  };

  const u = await one(
    `SELECT U.USER_ID, U.STATUS, P.PASSWORD_HASH, P.FAILED_ATTEMPTS,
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
  const bs = await one(`SELECT * FROM APPS.USERS.V_ACTIVE_BROWSER_SESSIONS WHERE BROWSER_SESSION_ID = ?`, [bsId]);
  const appSession = await ensureAppSession(bs, appRow);
  await audit(req, 'LOGIN', { userId: u.USER_ID, appId: appRow.APP_ID, browserSessionId: bsId, provider: 'LOCAL' });
  if (!appSession) return res.status(403).json({ error: `No access to ${appRow.APP_CODE}`, ...sessionPayload(bs, null) });
  res.json(sessionPayload(bs, appSession));
}));

// SSO check: called by an app on load. Reuses the browser session without a password.
app.get('/api/session', h(async (req, res) => {
  const appRow = await getApp(req.query.app);
  if (!appRow) return res.status(400).json({ error: 'Unknown or inactive application' });
  const { session: bs, reason, userId, browserSessionId } = await currentBrowserSession(req);
  if (!bs) {
    if (reason !== 'NO_COOKIE') {
      await audit(req, 'RELOGIN_REQUIRED', { userId, appId: appRow.APP_ID, browserSessionId, details: { reason } });
      res.clearCookie(SSO_COOKIE, cookieOpts);
    }
    return res.status(401).json({ error: 'Login required', reason });
  }
  const appSession = await ensureAppSession(bs, appRow);
  if (!appSession) return res.status(403).json({ error: `No access to ${appRow.APP_CODE}`, ...sessionPayload(bs, null) });
  await audit(req, 'SSO_REUSE', { userId: bs.USER_ID, appId: appRow.APP_ID, browserSessionId: bs.BROWSER_SESSION_ID, provider: bs.PROVIDER_CODE });
  res.json(sessionPayload(bs, appSession));
}));

// Logout. scope=app revokes only this app's session; default revokes SSO for all apps in this browser.
app.post('/api/logout', h(async (req, res) => {
  const appRow = await getApp(req.body.app);
  const { session: bs } = await currentBrowserSession(req);
  if (bs) {
    if (req.body.scope === 'app' && appRow) {
      await query(
        `UPDATE APPS.USERS.APP_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP()
         WHERE BROWSER_SESSION_ID = ? AND APP_ID = ? AND REVOKED_AT IS NULL`,
        [bs.BROWSER_SESSION_ID, appRow.APP_ID]
      );
    } else {
      await query(
        `UPDATE APPS.USERS.BROWSER_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP(), REVOKE_REASON = 'LOGOUT' WHERE BROWSER_SESSION_ID = ?`,
        [bs.BROWSER_SESSION_ID]
      );
      await query(
        `UPDATE APPS.USERS.APP_SESSIONS SET REVOKED_AT = CURRENT_TIMESTAMP() WHERE BROWSER_SESSION_ID = ? AND REVOKED_AT IS NULL`,
        [bs.BROWSER_SESSION_ID]
      );
      res.clearCookie(SSO_COOKIE, cookieOpts);
    }
    await audit(req, 'LOGOUT', { userId: bs.USER_ID, appId: appRow?.APP_ID, browserSessionId: bs.BROWSER_SESSION_ID, details: { scope: req.body.scope ?? 'all' } });
  }
  res.json({ ok: true });
}));

// Active SSO sessions of the current user (e.g. other browsers).
app.get('/api/my-sessions', h(async (req, res) => {
  const { session: bs } = await currentBrowserSession(req);
  if (!bs) return res.status(401).json({ error: 'Login required' });
  const rows = await query(
    `SELECT BROWSER_SESSION_ID, PROVIDER_CODE, USER_AGENT, IP_ADDRESS, CREATED_AT, LAST_SEEN_AT, EXPIRES_AT
     FROM APPS.USERS.V_ACTIVE_BROWSER_SESSIONS WHERE USER_ID = ? ORDER BY CREATED_AT DESC`,
    [bs.USER_ID]
  );
  res.json(rows.map((r) => ({ ...r, CURRENT: r.BROWSER_SESSION_ID === bs.BROWSER_SESSION_ID })));
}));

registerOidcRoutes(app, { h, getApp, audit, startBrowserSession, ensureAppSession });

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal error' });
});

const port = Number(env('PORT', 3001));
const host = env('HOST', '0.0.0.0');
app.listen(port, host, () => console.log(`Auth test server on http://${host}:${port}`));
