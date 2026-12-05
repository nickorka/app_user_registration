# User Registration (DCM project)

Snowflake [DCM](https://docs.snowflake.com/) project that defines a shared user registry and
single sign-on (SSO) session store for multiple web applications.

- Users register with **email + password** or an **OpenID Connect** provider that authenticates
  by email (Google, Facebook, Microsoft, Apple, ...). Email is the account key, so one user can
  link several login methods.
- A login creates a **browser session** bound to one browser on one computer. Any application
  opened in that same browser reuses it, so switching apps needs no re-login.
- Another browser or computer has no matching session and must log in again.

## Project

| Item | Value |
|---|---|
| DCM project | `APPS.PUBLIC.APP_USERS` |
| Target | `ORKAS_DBA` (account `EVOHOMA-LAB15936`, owner role `DBA`) |
| Managed schema | `APPS.USERS` |

```
manifest.yml                     DCM manifest (targets)
post_deploy.sql                  Seeds IDENTITY_PROVIDERS (idempotent MERGE)
sources/definitions/
  definitions.sql                Schema APPS.USERS and all tables
  serve.sql                      Consumption views
  access.sql                     Database roles and grants
```

## Data model

| Object | Purpose |
|---|---|
| `APPLICATIONS` | Web apps sharing the user base (`APP_CODE` unique) |
| `USERS` | One row per person; `EMAIL` (lower-cased) is unique; `STATUS` ACTIVE / LOCKED / DISABLED |
| `IDENTITY_PROVIDERS` | `LOCAL` (PASSWORD) and OIDC providers with `ISSUER_URL` |
| `USER_IDENTITIES` | Login methods linked to a user; unique on (`PROVIDER_CODE`, `PROVIDER_SUBJECT`) where subject is the OIDC `sub` |
| `USER_PASSWORDS` | Password hashes (argon2id/bcrypt), failed attempts, lockout |
| `USER_APP_ACCESS` | Which users may use which apps, with `APP_ROLE` |
| `BROWSER_SESSIONS` | SSO session per browser + device: `SESSION_TOKEN_HASH`, `DEVICE_FINGERPRINT_HASH`, idle timeout, absolute expiry, revocation |
| `APP_SESSIONS` | Per-app sessions issued under a browser session |
| `AUTH_CODES` | Single-use, 60-second codes the auth service sends to an app's `redirect_uri`; the app backend exchanges them (authenticated by `APPLICATIONS.CLIENT_SECRET_HASH`) for the app session |
| `AUTH_EVENTS` | Audit log (REGISTER, LOGIN, LOGIN_FAILED, SSO_REUSE, RELOGIN_REQUIRED, LOGOUT, REVOKE) |
| `V_ACTIVE_BROWSER_SESSIONS` | Valid SSO sessions (not revoked, not expired, within idle timeout, user active) |
| `V_USER_APP_SESSIONS` | Valid app sessions with user, app and app role |

```
USERS 1──* USER_IDENTITIES *──1 IDENTITY_PROVIDERS
  │  1──1 USER_PASSWORDS
  │  1──* USER_APP_ACCESS *──1 APPLICATIONS
  └─ 1──* BROWSER_SESSIONS 1──* APP_SESSIONS *──1 APPLICATIONS
                                   1──* AUTH_CODES *──1 APPLICATIONS
```

## SSO flow (implemented by the auth service)

1. **Login** – verify the password hash or the OIDC ID token. Find or create `USERS` by email and
   `USER_IDENTITIES`. Generate a random session token and set it as a `Secure; HttpOnly;
   SameSite` cookie on the shared auth domain. Insert `BROWSER_SESSIONS` with
   `SHA-256(token)` and a hash of the browser/device fingerprint.
2. **Open another app** – the app redirects to the auth service, which looks up
   `V_ACTIVE_BROWSER_SESSIONS` by `SESSION_TOKEN_HASH` **and** `DEVICE_FINGERPRINT_HASH`, checks
   `USER_APP_ACCESS`, inserts `APP_SESSIONS`, and updates `LAST_SEEN_AT`. No password prompt.
   It then redirects back to the app (only under `APPLICATIONS.BASE_URL`) with a one-time code
   (`AUTH_CODES`); the app backend exchanges the code server-to-server using its client secret.
3. **Another browser or computer** – no cookie or a different fingerprint means no match, so the
   user must log in (`RELOGIN_REQUIRED` event).
4. **Logout** – set `REVOKED_AT` on the browser session and its app sessions.

## Security notes

- Never store raw passwords or session tokens, only hashes.
- Snowflake does **not enforce** PK / UNIQUE / FK constraints on standard tables. The auth service
  must keep emails, provider subjects and token hashes unique.
- `APPS.USERS_RO` cannot read `USER_PASSWORDS` or raw session tables.
- Standard tables have query latency and warehouse cost on every lookup. For high-traffic
  per-request session checks, consider a cache (Redis/Postgres) in front of Snowflake.

## Access

| Database role | Grants |
|---|---|
| `APPS.USERS_RW` | USAGE on schema; SELECT / INSERT / UPDATE on all tables; SELECT on views (auth service) |
| `APPS.USERS_RO` | USAGE on schema; SELECT on views and `AUTH_EVENTS` (support / reporting) |

Grant a database role to an account role, e.g. `GRANT DATABASE ROLE APPS.USERS_RW TO ROLE AUTH_SERVICE;`.

## Deploy

On Windows, set UTF-8 output first to avoid a console encoding crash in the CLI:

```powershell
$env:PYTHONIOENCODING = 'utf-8'
snow dcm raw-analyze APPS.PUBLIC.APP_USERS -c ORKAS_DBA --target ORKAS_DBA
snow dcm plan        APPS.PUBLIC.APP_USERS -c ORKAS_DBA --target ORKAS_DBA --save-output
snow dcm deploy      APPS.PUBLIC.APP_USERS -c ORKAS_DBA --target ORKAS_DBA --alias <name>
```

Review `out/plan/plan_result.json` before deploying. Removing a `DEFINE` statement drops the object
on the next deploy.
