// OpenID Connect login (authorization code + PKCE) for providers in APPS.USERS.IDENTITY_PROVIDERS.
// Client credentials come from env: OIDC_<PROVIDER>_CLIENT_ID / OIDC_<PROVIDER>_CLIENT_SECRET.
// Apple: OIDC_APPLE_TEAM_ID, OIDC_APPLE_KEY_ID, OIDC_APPLE_PRIVATE_KEY_PATH (secret is a signed JWT).
import crypto from 'node:crypto';
import fs from 'node:fs';
import { Issuer, generators } from 'openid-client';
import { query, one } from './db.js';

const PUBLIC_URL = (process.env.PUBLIC_URL ?? 'http://localhost:5173').replace(/\/$/, '');
const STATE_COOKIE = 'oidc_state';
// SameSite=None so the cookie survives Apple's cross-site form_post callback.
const stateCookieOpts = { httpOnly: true, secure: true, sameSite: 'none', path: '/api/oidc', maxAge: 10 * 60 * 1000 };

const issuers = new Map();
const cfg = (code, k) => process.env[`OIDC_${code}_${k}`];
const isConfigured = (code) => Boolean(cfg(code, 'CLIENT_ID') && (cfg(code, 'CLIENT_SECRET') || code === 'APPLE'));
const redirectUri = (code) => `${PUBLIC_URL}/api/oidc/${code.toLowerCase()}/callback`;
const FB_API = 'v19.0';

// Facebook: exchange code (PKCE + secret) server-side, then read the profile from the Graph API.
// Graph only returns the user's confirmed primary email, so it is treated as verified.
async function facebookClaims(authCode, verifier) {
  const tokenUrl = new URL(`https://graph.facebook.com/${FB_API}/oauth/access_token`);
  tokenUrl.search = new URLSearchParams({
    client_id: cfg('FACEBOOK', 'CLIENT_ID'), client_secret: cfg('FACEBOOK', 'CLIENT_SECRET'),
    redirect_uri: redirectUri('FACEBOOK'), code: authCode, code_verifier: verifier,
  });
  const tok = await (await fetch(tokenUrl)).json();
  if (!tok.access_token) throw new Error(tok.error?.message ?? 'Facebook token exchange failed');
  const proof = crypto.createHmac('sha256', cfg('FACEBOOK', 'CLIENT_SECRET')).update(tok.access_token).digest('hex');
  const meUrl = new URL(`https://graph.facebook.com/${FB_API}/me`);
  meUrl.search = new URLSearchParams({ fields: 'id,name,email', access_token: tok.access_token, appsecret_proof: proof });
  const me = await (await fetch(meUrl)).json();
  if (!me.id) throw new Error(me.error?.message ?? 'Facebook profile request failed');
  return { sub: me.id, email: me.email, email_verified: Boolean(me.email), name: me.name };
}

function appleClientSecret() {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const data = `${b64({ alg: 'ES256', kid: cfg('APPLE', 'KEY_ID') })}.${b64({
    iss: cfg('APPLE', 'TEAM_ID'), iat: now, exp: now + 3600, aud: 'https://appleid.apple.com', sub: cfg('APPLE', 'CLIENT_ID'),
  })}`;
  const key = fs.readFileSync(cfg('APPLE', 'PRIVATE_KEY_PATH'), 'utf8');
  const sig = crypto.sign('sha256', Buffer.from(data), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return `${data}.${sig}`;
}

async function getProvider(code) {
  return one(
    `SELECT PROVIDER_CODE, NAME, ISSUER_URL FROM APPS.USERS.IDENTITY_PROVIDERS
     WHERE PROVIDER_CODE = ? AND PROVIDER_TYPE = 'OIDC' AND IS_ACTIVE`,
    [code]
  );
}

async function getClient(provider) {
  const code = provider.PROVIDER_CODE;
  let issuer = issuers.get(code);
  if (!issuer) {
    issuer = await Issuer.discover(provider.ISSUER_URL);
    issuers.set(code, issuer);
  }
  const apple = code === 'APPLE';
  return new issuer.Client({
    client_id: cfg(code, 'CLIENT_ID'),
    client_secret: apple ? appleClientSecret() : cfg(code, 'CLIENT_SECRET'),
    redirect_uris: [redirectUri(code)],
    response_types: ['code'],
    token_endpoint_auth_method: 'client_secret_post',
    id_token_signed_response_alg: issuer.id_token_signing_alg_values_supported?.[0] ?? 'RS256',
  });
}

// ID token iss must match IDENTITY_PROVIDERS.ISSUER_URL (Microsoft "common" accepts any tenant).
function issuerMatches(expected, iss, tid) {
  const norm = (s) => String(s ?? '').replace(/\/$/, '');
  if (norm(expected) === norm(iss)) return true;
  const m = norm(expected).match(/^(https:\/\/login\.microsoftonline\.com)\/(common|organizations|consumers)\/v2\.0$/);
  return Boolean(m && tid && norm(iss) === `${m[1]}/${tid}/v2.0`);
}

// Only redirect back to URLs under the application's BASE_URL (open-redirect protection).
function safeReturnTo(appRow, returnTo) {
  const fallback = `${appRow.BASE_URL ?? PUBLIC_URL}/?app=${encodeURIComponent(appRow.APP_CODE)}`;
  if (!returnTo || !appRow.BASE_URL) return fallback;
  try {
    const base = new URL(appRow.BASE_URL);
    const url = new URL(returnTo, base);
    const basePath = base.pathname.replace(/\/?$/, '/');
    return url.origin === base.origin && (url.pathname + '/').startsWith(basePath) ? url.href : fallback;
  } catch {
    return fallback;
  }
}

// Finds or creates the user for verified OIDC claims. Returns { userId, identityId, created } or { error }.
async function resolveUser(providerCode, claims, displayName) {
  const sub = String(claims.sub);
  const email = String(claims.email ?? '').trim().toLowerCase();
  const verified = claims.email_verified === true || claims.email_verified === 'true';

  const ident = await one(
    `SELECT I.IDENTITY_ID, I.USER_ID, I.UNLINKED_AT, U.STATUS, U.EMAIL, U.EMAIL_VERIFIED
     FROM APPS.USERS.USER_IDENTITIES I JOIN APPS.USERS.USERS U ON U.USER_ID = I.USER_ID
     WHERE I.PROVIDER_CODE = ? AND I.PROVIDER_SUBJECT = ?`,
    [providerCode, sub]
  );
  if (ident) {
    if (ident.UNLINKED_AT) return { error: 'IDENTITY_UNLINKED', userId: ident.USER_ID };
    if (ident.STATUS !== 'ACTIVE') return { error: `USER_${ident.STATUS}`, userId: ident.USER_ID };
    await query(`UPDATE APPS.USERS.USER_IDENTITIES SET LAST_USED_AT = CURRENT_TIMESTAMP() WHERE IDENTITY_ID = ?`, [ident.IDENTITY_ID]);
    if (verified && !ident.EMAIL_VERIFIED && email === ident.EMAIL) {
      await query(
        `UPDATE APPS.USERS.USERS SET EMAIL_VERIFIED = TRUE, EMAIL_VERIFIED_AT = CURRENT_TIMESTAMP(), UPDATED_AT = CURRENT_TIMESTAMP() WHERE USER_ID = ?`,
        [ident.USER_ID]
      );
    }
    return { userId: ident.USER_ID, identityId: ident.IDENTITY_ID, created: false };
  }

  if (!email) return { error: 'NO_EMAIL_CLAIM' };
  // Never auto-link an identity whose email the provider did not verify.
  if (!verified) return { error: 'EMAIL_NOT_VERIFIED' };

  const identityId = crypto.randomUUID();
  const existing = await one(`SELECT USER_ID, STATUS, EMAIL_VERIFIED FROM APPS.USERS.USERS WHERE EMAIL = ?`, [email]);
  let userId;
  if (existing) {
    if (existing.STATUS !== 'ACTIVE') return { error: `USER_${existing.STATUS}`, userId: existing.USER_ID };
    userId = existing.USER_ID;
    if (!existing.EMAIL_VERIFIED) {
      await query(
        `UPDATE APPS.USERS.USERS SET EMAIL_VERIFIED = TRUE, EMAIL_VERIFIED_AT = CURRENT_TIMESTAMP(), UPDATED_AT = CURRENT_TIMESTAMP() WHERE USER_ID = ?`,
        [userId]
      );
    }
  } else {
    userId = crypto.randomUUID();
    await query(
      `INSERT INTO APPS.USERS.USERS (USER_ID, EMAIL, EMAIL_VERIFIED, EMAIL_VERIFIED_AT, DISPLAY_NAME)
       SELECT ?, ?, TRUE, CURRENT_TIMESTAMP(), ?`,
      [userId, email, displayName || claims.name || null]
    );
  }
  await query(
    `INSERT INTO APPS.USERS.USER_IDENTITIES (IDENTITY_ID, USER_ID, PROVIDER_CODE, PROVIDER_SUBJECT, PROVIDER_EMAIL, LAST_USED_AT)
     SELECT ?, ?, ?, ?, ?, CURRENT_TIMESTAMP()`,
    [identityId, userId, providerCode, sub, email]
  );
  return { userId, identityId, created: !existing, linked: Boolean(existing) };
}

export function registerOidcRoutes(app, { h, getApp, audit, startBrowserSession, ensureAppSession }) {
  app.get('/api/oidc/providers', h(async (_req, res) => {
    const rows = await query(
      `SELECT PROVIDER_CODE, NAME FROM APPS.USERS.IDENTITY_PROVIDERS WHERE PROVIDER_TYPE = 'OIDC' AND IS_ACTIVE ORDER BY NAME`
    );
    res.json(rows.filter((r) => isConfigured(r.PROVIDER_CODE)));
  }));

  app.get('/api/oidc/:provider/start', h(async (req, res) => {
    const code = req.params.provider.toUpperCase();
    const provider = await getProvider(code);
    const appRow = await getApp(req.query.app);
    if (!provider || !isConfigured(code)) return res.status(404).json({ error: 'Provider not available' });
    if (!appRow) return res.status(400).json({ error: 'Unknown or inactive application' });

    const state = generators.state();
    const nonce = generators.nonce();
    const usePkce = code !== 'APPLE'; // Apple does not support PKCE
    const verifier = usePkce ? generators.codeVerifier() : null;
    res.cookie(STATE_COOKIE, JSON.stringify({ state, nonce, verifier, provider: code, app: appRow.APP_CODE, returnTo: req.query.returnTo ?? null }), stateCookieOpts);

    if (code === 'FACEBOOK') {
      // Facebook's OIDC endpoint is implicit-only (Limited Login); web uses its OAuth code flow + Graph API.
      const url = new URL(`https://www.facebook.com/${FB_API}/dialog/oauth`);
      url.search = new URLSearchParams({
        client_id: cfg(code, 'CLIENT_ID'), redirect_uri: redirectUri(code), response_type: 'code', scope: 'email public_profile',
        state, code_challenge: generators.codeChallenge(verifier), code_challenge_method: 'S256',
      });
      return res.redirect(url.href);
    }

    const client = await getClient(provider);
    const params = {
      scope: code === 'APPLE' ? 'openid email name' : 'openid email profile',
      state,
      nonce,
    };
    if (usePkce) Object.assign(params, { code_challenge: generators.codeChallenge(verifier), code_challenge_method: 'S256' });
    if (code === 'APPLE') params.response_mode = 'form_post'; // required by Apple when requesting email/name
    if (code === 'GOOGLE' || code === 'MICROSOFT') params.prompt = 'select_account';
    res.redirect(client.authorizationUrl(params));
  }));

  const callback = h(async (req, res) => {
    const code = req.params.provider.toUpperCase();
    let saved;
    try {
      saved = JSON.parse(req.cookies[STATE_COOKIE] ?? 'null');
    } catch {
      saved = null;
    }
    res.clearCookie(STATE_COOKIE, stateCookieOpts);
    const appRow = saved && (await getApp(saved.app));
    const back = (params) => {
      const url = new URL(appRow ? safeReturnTo(appRow, saved.returnTo) : PUBLIC_URL);
      for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
      return res.redirect(url.href);
    };
    if (!saved || saved.provider !== code || !appRow) return back({ error: 'INVALID_STATE' });

    const provider = await getProvider(code);
    if (!provider || !isConfigured(code)) return back({ error: 'PROVIDER_UNAVAILABLE' });
    if (code === 'FACEBOOK') {
      if (req.query.error) return back({ error: String(req.query.error) });
      if (req.query.state !== saved.state) return back({ error: 'INVALID_STATE' });
    }
    const client = code === 'FACEBOOK' ? null : await getClient(provider);
    const params = client ? client.callbackParams(req) : {};
    if (params.error) {
      await audit(req, 'LOGIN_FAILED', { appId: appRow.APP_ID, provider: code, details: { reason: 'PROVIDER_ERROR', error: params.error } });
      return back({ error: params.error });
    }

    let claims;
    try {
      if (code === 'FACEBOOK') {
        claims = await facebookClaims(String(req.query.code ?? ''), saved.verifier);
      } else {
        // Validates state, nonce, PKCE, token signature, aud, exp and (for MS multi-tenant) tid-based iss.
        const checks = { state: saved.state, nonce: saved.nonce };
        if (saved.verifier) checks.code_verifier = saved.verifier;
        const tokens = await client.callback(redirectUri(code), params, checks);
        claims = tokens.claims();
      }
    } catch (err) {
      await audit(req, 'LOGIN_FAILED', { appId: appRow.APP_ID, provider: code, details: { reason: 'TOKEN_VALIDATION', message: err.message } });
      return back({ error: 'TOKEN_VALIDATION_FAILED' });
    }
    if (code !== 'FACEBOOK' && !issuerMatches(provider.ISSUER_URL, claims.iss, claims.tid)) {
      await audit(req, 'LOGIN_FAILED', { appId: appRow.APP_ID, provider: code, details: { reason: 'ISSUER_MISMATCH', iss: claims.iss } });
      return back({ error: 'ISSUER_MISMATCH' });
    }

    // Apple sends the user's name only on first consent, in the form_post "user" field.
    let displayName = null;
    if (code === 'APPLE' && req.query.user) {
      try {
        const n = JSON.parse(String(req.query.user)).name ?? {};
        displayName = [n.firstName, n.lastName].filter(Boolean).join(' ') || null;
      } catch { /* ignore */ }
    }

    const r = await resolveUser(code, claims, displayName);
    if (r.error) {
      await audit(req, 'LOGIN_FAILED', { userId: r.userId ?? null, appId: appRow.APP_ID, provider: code, details: { reason: r.error } });
      return back({ error: r.error });
    }

    if (r.created) {
      await query(`INSERT INTO APPS.USERS.USER_APP_ACCESS (USER_ID, APP_ID) VALUES (?, ?)`, [r.userId, appRow.APP_ID]);
    }
    await query(`UPDATE APPS.USERS.USERS SET LAST_LOGIN_AT = CURRENT_TIMESTAMP(), UPDATED_AT = CURRENT_TIMESTAMP() WHERE USER_ID = ?`, [r.userId]);
    const bsId = await startBrowserSession(req, res, r.userId, r.identityId);
    await audit(req, r.created ? 'REGISTER' : 'LOGIN', {
      userId: r.userId, appId: appRow.APP_ID, browserSessionId: bsId, provider: code, details: r.linked ? { linked_identity: true } : null,
    });
    const bs = await one(`SELECT * FROM APPS.USERS.V_ACTIVE_BROWSER_SESSIONS WHERE BROWSER_SESSION_ID = ?`, [bsId]);
    const appSession = await ensureAppSession(bs, appRow);
    return back(appSession ? { login: code } : { error: 'NO_APP_ACCESS' });
  });

  app.get('/api/oidc/:provider/callback', callback);
  // form_post (Apple): bounce to GET so the browser sends its SameSite=Lax device/session cookies.
  app.post('/api/oidc/:provider/callback', (req, res) => {
    const url = new URL(redirectUri(req.params.provider.toUpperCase()));
    for (const k of ['code', 'state', 'error', 'error_description', 'user']) {
      if (typeof req.body?.[k] === 'string') url.searchParams.set(k, req.body[k]);
    }
    res.redirect(303, url.pathname + url.search);
  });
}
