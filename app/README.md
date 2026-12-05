# Auth test app (Node.js + React)

Test setup for the `APPS.USERS` schema from the `user_registration` DCM project: a **central auth service** plus any
number of **client apps**. Each can run on a different computer. The SSO cookie lives only on the auth service's
origin, so a user who has signed in to one app opens the others without a password, wherever they are hosted.

```
server/              Auth service (Express, snowflake-sdk) - login page, OIDC, /authorize, /token, ...
  public/login.html  Login / register page served by the auth service
  scripts/app-secret.js  Generates an app's client secret (stores only its hash)
client/              One client app: React UI + its own backend (server.js). Run one per APP_CODE
seed_test_apps.sql   Test applications APP_A (localhost:5173) and APP_B (localhost:5174)
```

## How it works

```
Browser            App backend (client/server.js)        Auth service (server/)            Snowflake
   |  Sign in  ------> /app/login
   |  <-- redirect to AUTH_URL/authorize?client_id&redirect_uri&state
   |  ---------------------------------------------------> /authorize
   |                                                 SSO cookie valid? -- no --> /login page (password / OIDC)
   |                                                 yes: app session + one-time code -> AUTH_CODES
   |  <-- redirect to APP/app/callback?code&state
   |  ------------------> /app/callback ---- POST /token (code + client secret) ---> app session
   |                      sets signed cookie <app>_sid
   |  /app/me ----------> /app/me ---------- POST /introspect (cached 15 s) -------> V_USER_APP_SESSIONS
```

| Endpoint (auth service) | Called by | Purpose |
|---|---|---|
| `GET /authorize` | browser | Reuse SSO or show login, then redirect to the app with a code (60 s, single use) |
| `GET /login`, `POST /api/login`, `POST /api/register` | browser | Password login on the auth origin |
| `GET /api/oidc/<provider>/start`, `.../callback` | browser | OIDC login |
| `GET /logout` | browser | Global logout: revokes the browser session and all its app sessions |
| `POST /token` | app backend | Exchange code for the app session (`client_id` + `client_secret`) |
| `POST /introspect` | app backend | Is this app session still valid? Records activity |
| `POST /revoke` | app backend | Logout from one app only |

Security notes:
- `redirect_uri` must be under the app's `APPLICATIONS.BASE_URL`; invalid requests get a 400 and are never redirected.
- Codes and client secrets are stored as SHA-256 hashes (`AUTH_CODES.CODE_HASH`, `APPLICATIONS.CLIENT_SECRET_HASH`).
- The browser never sees the app's client secret. The app session id sits in a signed `HttpOnly` cookie.

## DCM changes (deploy first)

The flow needs two schema additions, already made in `user_registration/sources/definitions`:
- `APPLICATIONS.CLIENT_SECRET_HASH`: new column (added at the end; existing data stays).
- `AUTH_CODES`: new table, granted to `APPS.USERS_RW` (not to `USERS_RO`).

Deploy them yourself:

```powershell
cd user_registration
$env:PYTHONIOENCODING = 'utf-8'
snow dcm raw-analyze APPS.PUBLIC.APP_USERS -c ORKAS_DBA --target ORKAS_DBA
snow dcm plan        APPS.PUBLIC.APP_USERS -c ORKAS_DBA --target ORKAS_DBA --save-output
# review out/plan/plan_result.json: expect ALTER APPLICATIONS (add column), CREATE AUTH_CODES, one GRANT; no DROPs
snow dcm deploy      APPS.PUBLIC.APP_USERS -c ORKAS_DBA --target ORKAS_DBA --alias auth-codes
```

## Setup (one computer)

1. In Snowflake (connection `ORKAS_DBA`), run `user_registration/post_deploy.sql` (identity providers) if it hasn't
   run, then `app/seed_test_apps.sql`.
2. Auth service: fill in `server/.env` (template `server/.env.example`), then:
   ```powershell
   cd app/server; npm install
   node scripts/app-secret.js APP_A   # prints APP_CLIENT_SECRET=... once
   node scripts/app-secret.js APP_B
   npm run dev                        # http://localhost:3001
   ```
3. App A: copy `client/.env.example` to `client/.env` and set `APP_CLIENT_SECRET` (APP_A's) and `COOKIE_SECRET`, then
   ```powershell
   cd app/client; npm install; npm run dev   # http://localhost:5173
   ```
4. App B, from the same folder with its own env file: create `client/.env.app_b` with `APP_CODE=APP_B`,
   `APP_PUBLIC_URL=http://localhost:5174`, `PORT=5174`, APP_B's secret and another `COOKIE_SECRET`, then in a new terminal:
   ```powershell
   cd app/client; $env:ENV_FILE = '.env.app_b'; npm run dev   # http://localhost:5174
   ```
5. Open http://localhost:5173 and sign in. Then follow the link to Test App B and click **Sign in** there: you come
   straight back signed in, without a password.

Browsers share cookies between ports of one host, so on a single computer all three run on `localhost`. App cookies are
prefixed with the app code (`app_a_sid`, `app_b_sid`) so they don't clash. For a more realistic test, open the auth
service as `127.0.0.1` (`PUBLIC_URL=http://127.0.0.1:3001`, `AUTH_URL=http://127.0.0.1:3001`).

For production, `npm run build` and then `npm start` in `client/` serves the built UI (`dist/`) from `server.js`.

## Different computers

Each part only needs to know the URLs of the others:

| Where | Setting | Value |
|---|---|---|
| Auth service `server/.env` | `PUBLIC_URL` | Auth service URL as **browsers** reach it, e.g. `https://auth.example.com` |
| | `HOST` / `PORT` | `0.0.0.0` / `3001`; open the port to browsers and app backends |
| | `COOKIE_SECURE` | `true` when served over HTTPS |
| | `TRUST_PROXY` | `1` if behind a reverse proxy (TLS termination), else `0` |
| Each app `client/.env` | `AUTH_URL` | Same as the auth service's `PUBLIC_URL` |
| | `AUTH_INTERNAL_URL` | How this backend reaches the auth service, if different (internal DNS); else empty |
| | `APP_PUBLIC_URL` | This app as browsers reach it, e.g. `https://app-a.example.com` |
| | `HOST` | `0.0.0.0` to accept browsers from other computers |
| Snowflake | `APPLICATIONS.BASE_URL` | Each app's `APP_PUBLIC_URL` (redirects are only allowed under it) |

```sql
UPDATE APPS.USERS.APPLICATIONS SET BASE_URL = 'https://app-a.example.com' WHERE APP_CODE = 'APP_A';
```

OIDC providers only ever redirect to the auth service, so adding apps needs no provider changes. Google, Microsoft and
Facebook accept plain `http` only for `localhost`; on real host names, serve the auth service over HTTPS.

## OIDC providers

Providers come from `APPS.USERS.IDENTITY_PROVIDERS` (seeded by the DCM `post_deploy.sql`). A provider shows on the
login page only when it is active there **and** its credentials are set in `server/.env`. Register one redirect URI per
provider, on the auth service: `<PUBLIC_URL>/api/oidc/<google|microsoft|facebook|apple>/callback`, locally
`http://localhost:3001/api/oidc/google/callback` etc.

| Provider | Notes |
|---|---|
| Google | Standard OIDC code flow + PKCE |
| Microsoft | `common` endpoint; ID token `iss` is accepted for any tenant (`tid`) |
| Facebook | Its OIDC endpoint is implicit-only, so web login uses the OAuth code flow + PKCE and the Graph `/me` API. Subject is the app-scoped user id |
| Apple | `form_post` callback; client secret is a JWT signed from your `.p8` key. Apple requires an HTTPS, non-localhost redirect URI |

### Getting the `OIDC_*` values

Restart the auth service after editing `server/.env`. Provider consoles change their menu names from time to time;
the steps below describe them as of writing.

#### Google -> `OIDC_GOOGLE_CLIENT_ID`, `OIDC_GOOGLE_CLIENT_SECRET`

1. Open https://console.cloud.google.com/ and create or select a project.
2. **APIs & Services -> OAuth consent screen** (Google Auth Platform): configure it with User type **External**, an app
   name and a support email. Scopes `openid`, `email` and `profile` are enough. While the app is in **Testing**, add
   your Google accounts under **Test users**.
3. **APIs & Services -> Credentials -> Create credentials -> OAuth client ID**, Application type **Web application**.
4. Under **Authorized redirect URIs**, add `http://localhost:3001/api/oidc/google/callback`.
5. Copy **Client ID** to `OIDC_GOOGLE_CLIENT_ID` and **Client secret** to `OIDC_GOOGLE_CLIENT_SECRET`.

#### Microsoft -> `OIDC_MICROSOFT_CLIENT_ID`, `OIDC_MICROSOFT_CLIENT_SECRET`

1. Open https://entra.microsoft.com/ (or the Azure portal) -> **Identity -> Applications -> App registrations -> New
   registration**.
2. Under **Supported account types**, choose **Accounts in any organizational directory and personal Microsoft
   accounts**. This matches the `common` issuer seeded in `IDENTITY_PROVIDERS`.
3. Under **Redirect URI**, choose platform **Web** and enter `http://localhost:3001/api/oidc/microsoft/callback`.
4. On the **Overview** page, copy **Application (client) ID** to `OIDC_MICROSOFT_CLIENT_ID`.
5. Go to **Certificates & secrets -> Client secrets -> New client secret**. Copy the secret's **Value** (not the
   "Secret ID") to `OIDC_MICROSOFT_CLIENT_SECRET`. It is shown only once and expires; note the expiry date.
6. Optional: under **Token configuration -> Add optional claim -> ID**, add `email`.

> Microsoft ID tokens normally do not contain `email_verified`. Because the server only creates or links users whose
> email the provider marks as verified, a first Microsoft login with an email that isn't yet registered fails with
> `EMAIL_NOT_VERIFIED`. Logins by an already linked identity work. Decide whether to trust Microsoft emails before
> relaxing that check in `resolveUser` (`server/src/oidc.js`).

#### Facebook -> `OIDC_FACEBOOK_CLIENT_ID`, `OIDC_FACEBOOK_CLIENT_SECRET`

1. Open https://developers.facebook.com/apps/ -> **Create app**, and pick the use case **Authenticate and request data
   from users with Facebook Login**.
2. In the use case's **Customize -> Permissions**, make sure `email` is added (`public_profile` is included by default).
3. Under **Facebook Login -> Settings -> Valid OAuth Redirect URIs**, add
   `http://localhost:3001/api/oidc/facebook/callback`. While the app is in **Development** mode, `localhost` redirects
   are allowed.
4. Go to **App settings -> Basic**. Copy **App ID** to `OIDC_FACEBOOK_CLIENT_ID` and **App secret** (click **Show**) to
   `OIDC_FACEBOOK_CLIENT_SECRET`.
5. In Development mode, only users with a role on the app (admin, developer or tester) can log in. Add testers under
   **App roles**.

#### Apple -> `OIDC_APPLE_CLIENT_ID`, `OIDC_APPLE_TEAM_ID`, `OIDC_APPLE_KEY_ID`, `OIDC_APPLE_PRIVATE_KEY_PATH`

Requires a paid Apple Developer Program membership. Apple doesn't accept `localhost` or plain-HTTP return URLs, so
expose the **auth service** through an HTTPS tunnel (for example `cloudflared tunnel --url http://localhost:3001` or
`ngrok http 3001`) and use the tunnel's host below.

1. **Team ID:** go to https://developer.apple.com/account -> **Membership details** and copy **Team ID** to
   `OIDC_APPLE_TEAM_ID`.
2. **App ID:** go to **Certificates, Identifiers & Profiles -> Identifiers -> +** -> **App IDs**. Register one (for
   example `com.example.authtest`) with **Sign In with Apple** enabled.
3. **Services ID (the client id):** go to **Identifiers -> +** -> **Services IDs** and register one (for example
   `com.example.authtest.web`). Copy this identifier to `OIDC_APPLE_CLIENT_ID`. Enable **Sign In with Apple ->
   Configure**:
   - Primary App ID: the App ID from step 2.
   - Domains: `<tunnel-host>`.
   - Return URLs: `https://<tunnel-host>/api/oidc/apple/callback`.
4. **Key:** go to **Keys -> +**, enable **Sign In with Apple** (Configure -> pick the primary App ID), and register.
   Download the `.p8` file; it can be downloaded only once. Store it outside the repo (for example
   `C:/Users/<you>/.keys/AuthKey_XXXXXXXXXX.p8`) and set `OIDC_APPLE_PRIVATE_KEY_PATH` to that path. Copy the key's
   **Key ID** to `OIDC_APPLE_KEY_ID`.
5. Point everything at the tunnel: `PUBLIC_URL=https://<tunnel-host>` and `COOKIE_SECURE=true` in `server/.env`, and
   `AUTH_URL=https://<tunnel-host>` in each app's `client/.env`. The apps themselves can stay on `localhost`.

Apple returns the user's name only on the very first consent. To test it again, remove the app under
https://account.apple.com -> **Sign-In and Security -> Sign in with Apple**.

### Account linking

Rules (per the column comments in `definitions.sql`):
- Lookup is by (`PROVIDER_CODE`, `PROVIDER_SUBJECT` = `sub`), never by email first.
- A new identity links to an existing user with the same email only if the provider says the email is verified;
  otherwise login is refused (`EMAIL_NOT_VERIFIED`). Linking also marks `USERS.EMAIL_VERIFIED`.
- Unlinked identities (`UNLINKED_AT` set) and non-ACTIVE users are rejected.
- The ID token's `iss` must match `IDENTITY_PROVIDERS.ISSUER_URL`.

## Test scenarios

| Scenario | Expected |
|---|---|
| Sign in on APP_A, register | `REGISTER` event, browser session, app session, code exchanged once |
| Open APP_B, click Sign in | Back immediately without a password: `SSO_REUSE`, new app session for APP_B (access auto-granted if `AUTO_GRANT_ACCESS=true`) |
| Reuse a `code` (replay the callback URL) | `invalid_grant`; codes are single use and expire after 60 s |
| Other browser / incognito | Login page shown (no SSO cookie) |
| Copy `sso_token` cookie to another browser | `FINGERPRINT_MISMATCH`, session revoked, `RELOGIN_REQUIRED` |
| 5 wrong passwords | `LOCKED_UNTIL` set, HTTP 423 |
| "Logout from this app" on APP_A | APP_A session revoked; Sign in on APP_A returns without a password (SSO still valid) |
| "Logout everywhere" | Browser session revoked; APP_B's next check (within 15 s cache) shows signed out |
| Password user, then "Continue with Google" with the same verified email | Google identity linked to the same user (`LOGIN` with `linked_identity`) |
