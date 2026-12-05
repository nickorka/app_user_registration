# Auth test app (Node.js + React)

Minimal app to test the `APPS.USERS` schema from the `user_registration` DCM project:
email/password registration and login, browser-bound SSO reuse across apps, lockout, logout.

```
server/   Express API (snowflake-sdk, bcrypt) on :3001
client/   React (Vite) on :5173, proxies /api to the server
seed_test_apps.sql   Inserts test applications APP_A and APP_B
```

## Setup

1. Deploy the DCM project, then run `seed_test_apps.sql` in Snowflake.
2. Server:
   ```powershell
   cd app/server; Copy-Item .env.example .env   # fill in credentials
   npm install; npm run dev
   ```
   The role used must have `DATABASE ROLE APPS.USERS_RW` and a warehouse.
3. Client:
   ```powershell
   cd app/client; npm install; npm run dev
   ```
4. Open http://localhost:5173/?app=APP_A

## Server and client on different computers

The browser only talks to the client's dev server (Vite). Vite forwards `/api/*` to the Node server, so cookies stay
on one origin and no CORS setup is needed.

```
Browser ──> CLIENT-PC:5173 (Vite) ──/api proxy──> SERVER-PC:3001 (Node) ──> Snowflake
```

**Server computer** (`server/.env`):

| Key | Value |
|---|---|
| `HOST` | `0.0.0.0`, so the client computer can reach it |
| `PORT` | `3001`; allow it inbound in the firewall, ideally only from the client computer |
| `TRUST_PROXY` | `1`, so the browser's IP (from Vite's `X-Forwarded-For`) is logged instead of the client PC's |
| `PUBLIC_URL` | The URL the **browser** uses to open the client, e.g. `http://client-pc:5173`. Not the server's URL |
| `SNOWFLAKE_PRIVATE_KEY_PATH` | Path to the key on the **server** computer |

**Client computer**: copy `client/.env.example` to `client/.env`:

| Key | Value |
|---|---|
| `API_TARGET` | `http://<server-host>:3001` |
| `CLIENT_HOST` | `0.0.0.0` if browsers on other computers open the client; `localhost` if the browser runs on the client computer |
| `ALLOWED_HOSTS` | Host names browsers use besides `localhost` / IP addresses, e.g. `client-pc,client-pc.lan` |

**Snowflake**: each app's `BASE_URL` must be the origin the browser uses. After login, the server only redirects back
under that origin:

```sql
UPDATE APPS.USERS.APPLICATIONS SET BASE_URL = 'http://client-pc:5173' WHERE APP_CODE IN ('APP_A','APP_B');
```

**OIDC**: register `<PUBLIC_URL>/api/oidc/<provider>/callback` with each provider. Google, Microsoft and Facebook
accept plain `http` only for `localhost`. For any other host name, serve the client over HTTPS (tunnel or reverse proxy
with a certificate) and set `COOKIE_SECURE=true`.

**Quick check**: from the client computer, `http://<server-host>:3001/api/apps` should return JSON. In the browser,
`http://<client-host>:5173/api/apps` should return the same through the proxy. `ECONNREFUSED` in the Vite log means
`API_TARGET` is wrong, the server isn't running, or the firewall is blocking it.

## OIDC providers

Providers come from `APPS.USERS.IDENTITY_PROVIDERS` (seeded by the DCM `post_deploy.sql`). A provider shows on the
login page only when it is active there **and** its credentials are set in `server/.env`. Register this redirect URI
with each provider: `http://localhost:5173/api/oidc/<google|microsoft|facebook|apple>/callback`.

| Provider | Notes |
|---|---|
| Google | Standard OIDC code flow + PKCE |
| Microsoft | `common` endpoint; ID token `iss` is accepted for any tenant (`tid`) |
| Facebook | Its OIDC endpoint is implicit-only, so web login uses the OAuth code flow + PKCE and the Graph `/me` API. Subject is the app-scoped user id |
| Apple | `form_post` callback; client secret is a JWT signed from your `.p8` key. Apple requires an HTTPS, non-localhost redirect URI (use a tunnel and set `PUBLIC_URL`) |

### Getting the `OIDC_*` values

Restart the server after editing `server/.env`. Provider consoles change their menu names from time to time; the steps
below describe them as of writing.

#### Google -> `OIDC_GOOGLE_CLIENT_ID`, `OIDC_GOOGLE_CLIENT_SECRET`

1. Open https://console.cloud.google.com/ and create or select a project.
2. **APIs & Services -> OAuth consent screen** (Google Auth Platform): configure it with User type **External**, an app
   name and a support email. Scopes `openid`, `email` and `profile` are enough. While the app is in **Testing**, add
   your Google accounts under **Test users**.
3. **APIs & Services -> Credentials -> Create credentials -> OAuth client ID**, Application type **Web application**.
4. Under **Authorized redirect URIs**, add `http://localhost:5173/api/oidc/google/callback`.
5. Copy **Client ID** to `OIDC_GOOGLE_CLIENT_ID` and **Client secret** to `OIDC_GOOGLE_CLIENT_SECRET`.

#### Microsoft -> `OIDC_MICROSOFT_CLIENT_ID`, `OIDC_MICROSOFT_CLIENT_SECRET`

1. Open https://entra.microsoft.com/ (or the Azure portal) -> **Identity -> Applications -> App registrations -> New
   registration**.
2. Under **Supported account types**, choose **Accounts in any organizational directory and personal Microsoft
   accounts**. This matches the `common` issuer seeded in `IDENTITY_PROVIDERS`.
3. Under **Redirect URI**, choose platform **Web** and enter `http://localhost:5173/api/oidc/microsoft/callback`.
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
   `http://localhost:5173/api/oidc/facebook/callback`. While the app is in **Development** mode, `localhost` redirects
   are allowed.
4. Go to **App settings -> Basic**. Copy **App ID** to `OIDC_FACEBOOK_CLIENT_ID` and **App secret** (click **Show**) to
   `OIDC_FACEBOOK_CLIENT_SECRET`.
5. In Development mode, only users with a role on the app (admin, developer or tester) can log in. Add testers under
   **App roles**.

#### Apple -> `OIDC_APPLE_CLIENT_ID`, `OIDC_APPLE_TEAM_ID`, `OIDC_APPLE_KEY_ID`, `OIDC_APPLE_PRIVATE_KEY_PATH`

Requires a paid Apple Developer Program membership. Apple doesn't accept `localhost` or plain-HTTP return URLs, so
expose the client through an HTTPS tunnel (for example `cloudflared tunnel --url http://localhost:5173` or
`ngrok http 5173`) and use the tunnel's host below.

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
5. Point the app at the tunnel:
   - In `server/.env`, set `PUBLIC_URL=https://<tunnel-host>`.
   - Set the test apps' `BASE_URL` to the same origin, so the post-login redirect stays on the tunnel host and its
     cookies:
     `UPDATE APPS.USERS.APPLICATIONS SET BASE_URL = 'https://<tunnel-host>' WHERE APP_CODE IN ('APP_A','APP_B');`
   - Allow the host in Vite (`client/vite.config.js`): add `allowedHosts: ['<tunnel-host>']` to `server`.
   - Open the app via `https://<tunnel-host>/?app=APP_A`.

Apple returns the user's name only on the very first consent. To test it again, remove the app under
https://account.apple.com -> **Sign-In and Security -> Sign in with Apple**.

### Account linking

Rules (per the column comments in `definitions.sql`):
- Lookup is by (`PROVIDER_CODE`, `PROVIDER_SUBJECT` = `sub`), never by email first.
- A new identity links to an existing user with the same email only if the provider says the email is verified;
  otherwise login is refused (`EMAIL_NOT_VERIFIED`). Linking also marks `USERS.EMAIL_VERIFIED`.
- Unlinked identities (`UNLINKED_AT` set) and non-ACTIVE users are rejected.
- The ID token's `iss` must match `IDENTITY_PROVIDERS.ISSUER_URL`.

No DCM schema changes were needed; client secrets stay in the server env, not in Snowflake.

## Test scenarios

| Scenario | Expected |
|---|---|
| Register in APP_A | `REGISTER` event, browser + app session created |
| Switch to APP_B | `SSO_REUSE`, new app session, no password (access auto-granted if `AUTO_GRANT_ACCESS=true`) |
| Open in another browser / incognito | `Login required (NO_COOKIE)` |
| Copy `sso_token` cookie to another browser | `FINGERPRINT_MISMATCH`, session revoked, `RELOGIN_REQUIRED` |
| 5 wrong passwords | `LOCKED_UNTIL` set, HTTP 423 |
| Logout from this app / everywhere | App session revoked / browser session revoked |
| Register with password, then "Continue with Google" using the same verified email | Google identity linked to the same user (`LOGIN` with `linked_identity`) |
| Google login in APP_A, then switch to APP_B | `SSO_REUSE`, provider shown as `GOOGLE` |
