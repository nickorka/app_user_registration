-- Shared user registry and SSO session store for web applications.
-- Primary/unique/foreign keys are informational only in Snowflake (not enforced);
-- the auth service must guarantee uniqueness (e.g. lower-cased EMAIL).

DEFINE SCHEMA APPS.USERS
    COMMENT = 'Shared users, identities, app access and SSO sessions';

-- Registered web applications that share the user base.
DEFINE TABLE APPS.USERS.APPLICATIONS (
    APP_ID VARCHAR(36) NOT NULL DEFAULT UUID_STRING()
        COMMENT 'Application identifier; referenced by USER_APP_ACCESS and APP_SESSIONS',
    APP_CODE VARCHAR(50) NOT NULL
        COMMENT 'Stable short code each app sends to the auth service (e.g. client_id) to identify itself; must be unique',
    NAME VARCHAR(200) NOT NULL,
    BASE_URL VARCHAR(500)
        COMMENT 'App origin; auth service only redirects back to URLs under this base after SSO (open-redirect protection)',
    IS_ACTIVE BOOLEAN NOT NULL DEFAULT TRUE
        COMMENT 'FALSE disables login and SSO into this app without deleting data',
    CREATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    UPDATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    CLIENT_SECRET_HASH VARCHAR(128)
        COMMENT 'SHA-256 hex of the app backend secret used to call the auth service (/token, /introspect, /revoke). Raw secret is never stored; NULL means the app cannot exchange codes',
    CONSTRAINT PK_APPLICATIONS PRIMARY KEY (APP_ID),
    CONSTRAINT UQ_APPLICATIONS_CODE UNIQUE (APP_CODE)
)
COMMENT = 'Web applications that share user registration and SSO';

-- One row per person; email is the account key across all login methods.
DEFINE TABLE APPS.USERS.USERS (
    USER_ID VARCHAR(36) NOT NULL DEFAULT UUID_STRING()
        COMMENT 'Global user id shared by all apps; apps store this, never the email, as the user foreign key',
    EMAIL VARCHAR(320) NOT NULL
        COMMENT 'Account key. Store trimmed and lower-cased; check existence before insert (uniqueness not enforced). OIDC logins with the same verified email link to this user',
    EMAIL_VERIFIED BOOLEAN NOT NULL DEFAULT FALSE
        COMMENT 'TRUE after email confirmation link or when an OIDC provider returns email_verified=true. Do not auto-link OIDC identities to unverified emails',
    EMAIL_VERIFIED_AT TIMESTAMP_LTZ,
    DISPLAY_NAME VARCHAR(200),
    STATUS VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'
        COMMENT 'ACTIVE, LOCKED, DISABLED. Only ACTIVE users may log in or reuse SSO sessions; on LOCKED/DISABLED revoke all BROWSER_SESSIONS',
    LAST_LOGIN_AT TIMESTAMP_LTZ
        COMMENT 'Set on every interactive login (not on SSO reuse)',
    CREATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    UPDATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    CONSTRAINT PK_USERS PRIMARY KEY (USER_ID),
    CONSTRAINT UQ_USERS_EMAIL UNIQUE (EMAIL)
)
COMMENT = 'Registered users. EMAIL stored lower-cased. STATUS: ACTIVE, LOCKED, DISABLED';

-- Supported login methods: LOCAL (email + password) and OpenID Connect providers.
DEFINE TABLE APPS.USERS.IDENTITY_PROVIDERS (
    PROVIDER_CODE VARCHAR(30) NOT NULL
        COMMENT 'LOCAL, GOOGLE, FACEBOOK, MICROSOFT, APPLE, ... used by apps to choose the login button / flow',
    PROVIDER_TYPE VARCHAR(20) NOT NULL
        COMMENT 'PASSWORD for LOCAL, OIDC for OpenID Connect providers',
    NAME VARCHAR(100) NOT NULL,
    ISSUER_URL VARCHAR(500)
        COMMENT 'OIDC issuer; auth service must match the ID token iss claim against this value',
    IS_ACTIVE BOOLEAN NOT NULL DEFAULT TRUE
        COMMENT 'FALSE hides the provider from login pages and rejects new logins through it',
    CREATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    CONSTRAINT PK_IDENTITY_PROVIDERS PRIMARY KEY (PROVIDER_CODE)
)
COMMENT = 'Login providers. PROVIDER_TYPE: PASSWORD, OIDC (GOOGLE, FACEBOOK, MICROSOFT, APPLE, ...)';

-- Login methods linked to a user (a user may have password and several OIDC identities).
DEFINE TABLE APPS.USERS.USER_IDENTITIES (
    IDENTITY_ID VARCHAR(36) NOT NULL DEFAULT UUID_STRING()
        COMMENT 'Identity used for a login; recorded on BROWSER_SESSIONS.IDENTITY_ID',
    USER_ID VARCHAR(36) NOT NULL,
    PROVIDER_CODE VARCHAR(30) NOT NULL,
    PROVIDER_SUBJECT VARCHAR(255) NOT NULL
        COMMENT 'OIDC sub claim (stable per provider). Look up OIDC logins by (PROVIDER_CODE, PROVIDER_SUBJECT), not by email. For LOCAL use USER_ID',
    PROVIDER_EMAIL VARCHAR(320)
        COMMENT 'Email returned by the provider at link time; informational, may differ from USERS.EMAIL later',
    LINKED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    LAST_USED_AT TIMESTAMP_LTZ
        COMMENT 'Updated on each successful login through this identity',
    UNLINKED_AT TIMESTAMP_LTZ
        COMMENT 'Set when the user removes this login method; non-NULL identities must be rejected at login',
    CONSTRAINT PK_USER_IDENTITIES PRIMARY KEY (IDENTITY_ID),
    CONSTRAINT UQ_USER_IDENTITIES_SUBJECT UNIQUE (PROVIDER_CODE, PROVIDER_SUBJECT),
    CONSTRAINT FK_USER_IDENTITIES_USER FOREIGN KEY (USER_ID) REFERENCES APPS.USERS.USERS (USER_ID),
    CONSTRAINT FK_USER_IDENTITIES_PROVIDER FOREIGN KEY (PROVIDER_CODE) REFERENCES APPS.USERS.IDENTITY_PROVIDERS (PROVIDER_CODE)
)
COMMENT = 'User login identities. PROVIDER_SUBJECT is the OIDC sub claim, or USER_ID for LOCAL';

-- Password credentials for LOCAL identities. Only hashes are stored (hashed by the auth service).
DEFINE TABLE APPS.USERS.USER_PASSWORDS (
    USER_ID VARCHAR(36) NOT NULL,
    PASSWORD_HASH VARCHAR(512) NOT NULL
        COMMENT 'Salted slow hash (argon2id/bcrypt encoded string) produced by the auth service. Never store or log the plain password',
    HASH_ALGORITHM VARCHAR(30) NOT NULL
        COMMENT 'e.g. ARGON2ID, BCRYPT; on login, rehash with the current algorithm if this is outdated',
    FAILED_ATTEMPTS NUMBER(5,0) NOT NULL DEFAULT 0
        COMMENT 'Incremented on wrong password, reset to 0 on success; when it reaches the threshold set LOCKED_UNTIL',
    LOCKED_UNTIL TIMESTAMP_LTZ
        COMMENT 'Reject password logins while CURRENT_TIMESTAMP < LOCKED_UNTIL (brute-force protection)',
    PASSWORD_UPDATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP()
        COMMENT 'On password change revoke all other BROWSER_SESSIONS of the user',
    CONSTRAINT PK_USER_PASSWORDS PRIMARY KEY (USER_ID),
    CONSTRAINT FK_USER_PASSWORDS_USER FOREIGN KEY (USER_ID) REFERENCES APPS.USERS.USERS (USER_ID)
)
COMMENT = 'Password hashes (argon2id/bcrypt) for email+password login';

-- Which users may use which applications.
DEFINE TABLE APPS.USERS.USER_APP_ACCESS (
    USER_ID VARCHAR(36) NOT NULL,
    APP_ID VARCHAR(36) NOT NULL,
    APP_ROLE VARCHAR(50) NOT NULL DEFAULT 'USER'
        COMMENT 'Role inside the app (e.g. USER, ADMIN); passed to the app in the session/token claims for authorization',
    GRANTED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    REVOKED_AT TIMESTAMP_LTZ
        COMMENT 'Non-NULL removes access: block new APP_SESSIONS for this app and revoke existing ones',
    CONSTRAINT PK_USER_APP_ACCESS PRIMARY KEY (USER_ID, APP_ID),
    CONSTRAINT FK_USER_APP_ACCESS_USER FOREIGN KEY (USER_ID) REFERENCES APPS.USERS.USERS (USER_ID),
    CONSTRAINT FK_USER_APP_ACCESS_APP FOREIGN KEY (APP_ID) REFERENCES APPS.USERS.APPLICATIONS (APP_ID)
)
COMMENT = 'User access to applications; REVOKED_AT set when access is removed';

-- SSO session bound to one browser on one computer. Shared by all apps opened in that browser.
-- A request from another browser/computer has no matching token + fingerprint and must re-login.
DEFINE TABLE APPS.USERS.BROWSER_SESSIONS (
    BROWSER_SESSION_ID VARCHAR(36) NOT NULL DEFAULT UUID_STRING()
        COMMENT 'SSO session id; parent of APP_SESSIONS. Not secret, never use it as the cookie value',
    USER_ID VARCHAR(36) NOT NULL,
    IDENTITY_ID VARCHAR(36) NOT NULL
        COMMENT 'Login method used to start this session (password or which OIDC provider)',
    SESSION_TOKEN_HASH VARCHAR(128) NOT NULL
        COMMENT 'SHA-256 hex of the random token (>=32 bytes) set as Secure HttpOnly SameSite cookie on the shared auth domain. Apps look up by hashing the cookie value; raw token is never stored',
    DEVICE_FINGERPRINT_HASH VARCHAR(128) NOT NULL
        COMMENT 'Hash of stable browser/device attributes (user agent family, platform, device cookie id). Must match on reuse; mismatch => force re-login (stolen cookie / other browser)',
    USER_AGENT VARCHAR(1000)
        COMMENT 'Raw User-Agent at login; shown to users in "active sessions" lists',
    IP_ADDRESS VARCHAR(45)
        COMMENT 'Client IP (IPv4/IPv6) at login; informational, not used for matching (IPs change on mobile/VPN)',
    CREATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    LAST_SEEN_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP()
        COMMENT 'Updated on each SSO reuse / app activity (throttle, e.g. once per minute); drives idle timeout',
    IDLE_TIMEOUT_MINUTES NUMBER(6,0) NOT NULL DEFAULT 30
        COMMENT 'Session is invalid when LAST_SEEN_AT + IDLE_TIMEOUT_MINUTES is in the past',
    EXPIRES_AT TIMESTAMP_LTZ NOT NULL
        COMMENT 'Absolute lifetime set at login (e.g. +12h, or +30d for remember-me); never extended by activity',
    REVOKED_AT TIMESTAMP_LTZ
        COMMENT 'Set on logout, password change, user lock or admin action; ends SSO for all apps in this browser',
    REVOKE_REASON VARCHAR(50)
        COMMENT 'LOGOUT, PASSWORD_CHANGED, USER_LOCKED, ADMIN, FINGERPRINT_MISMATCH',
    CONSTRAINT PK_BROWSER_SESSIONS PRIMARY KEY (BROWSER_SESSION_ID),
    CONSTRAINT UQ_BROWSER_SESSIONS_TOKEN UNIQUE (SESSION_TOKEN_HASH),
    CONSTRAINT FK_BROWSER_SESSIONS_USER FOREIGN KEY (USER_ID) REFERENCES APPS.USERS.USERS (USER_ID),
    CONSTRAINT FK_BROWSER_SESSIONS_IDENTITY FOREIGN KEY (IDENTITY_ID) REFERENCES APPS.USERS.USER_IDENTITIES (IDENTITY_ID)
)
COMMENT = 'SSO sessions per browser+device. Token kept in HttpOnly cookie; only SHA-256 hashes stored';

-- Per-application sessions issued under a browser (SSO) session without re-login.
DEFINE TABLE APPS.USERS.APP_SESSIONS (
    APP_SESSION_ID VARCHAR(36) NOT NULL DEFAULT UUID_STRING()
        COMMENT 'Session id issued to one app (e.g. sid claim in the app token); app validates it via V_USER_APP_SESSIONS',
    BROWSER_SESSION_ID VARCHAR(36) NOT NULL
        COMMENT 'Parent SSO session; app session is valid only while the parent browser session is valid',
    APP_ID VARCHAR(36) NOT NULL,
    CREATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    LAST_SEEN_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP()
        COMMENT 'Last activity in this app; also bump parent BROWSER_SESSIONS.LAST_SEEN_AT',
    EXPIRES_AT TIMESTAMP_LTZ NOT NULL
        COMMENT 'App session lifetime; must not exceed parent BROWSER_SESSIONS.EXPIRES_AT',
    REVOKED_AT TIMESTAMP_LTZ
        COMMENT 'Set on logout from this app only; revoking the parent browser session ends all app sessions',
    CONSTRAINT PK_APP_SESSIONS PRIMARY KEY (APP_SESSION_ID),
    CONSTRAINT FK_APP_SESSIONS_BROWSER FOREIGN KEY (BROWSER_SESSION_ID) REFERENCES APPS.USERS.BROWSER_SESSIONS (BROWSER_SESSION_ID),
    CONSTRAINT FK_APP_SESSIONS_APP FOREIGN KEY (APP_ID) REFERENCES APPS.USERS.APPLICATIONS (APP_ID)
)
COMMENT = 'App-level sessions derived from a browser SSO session';

-- One-time authorization codes handed to an app (via browser redirect) and exchanged by its backend for the app session.
DEFINE TABLE APPS.USERS.AUTH_CODES (
    CODE_HASH VARCHAR(128) NOT NULL
        COMMENT 'SHA-256 hex of the random code (>=32 bytes) sent to the app redirect_uri; raw code is never stored',
    APP_SESSION_ID VARCHAR(36) NOT NULL
        COMMENT 'App session the code grants once exchanged',
    APP_ID VARCHAR(36) NOT NULL
        COMMENT 'Only this application (authenticated by CLIENT_SECRET_HASH) may exchange the code',
    REDIRECT_URI VARCHAR(1000) NOT NULL
        COMMENT 'redirect_uri of the authorize request; the exchange must send the same value',
    CREATED_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    EXPIRES_AT TIMESTAMP_LTZ NOT NULL
        COMMENT 'Short lifetime (e.g. +60s); expired codes are rejected',
    USED_AT TIMESTAMP_LTZ
        COMMENT 'Set atomically on exchange (UPDATE ... WHERE USED_AT IS NULL); non-NULL codes are rejected (single use)',
    CONSTRAINT PK_AUTH_CODES PRIMARY KEY (CODE_HASH),
    CONSTRAINT FK_AUTH_CODES_APP_SESSION FOREIGN KEY (APP_SESSION_ID) REFERENCES APPS.USERS.APP_SESSIONS (APP_SESSION_ID),
    CONSTRAINT FK_AUTH_CODES_APP FOREIGN KEY (APP_ID) REFERENCES APPS.USERS.APPLICATIONS (APP_ID)
)
COMMENT = 'Single-use, short-lived authorization codes exchanged by app backends for APP_SESSIONS';

-- Authentication audit trail.
DEFINE TABLE APPS.USERS.AUTH_EVENTS (
    EVENT_ID VARCHAR(36) NOT NULL DEFAULT UUID_STRING(),
    EVENT_TYPE VARCHAR(30) NOT NULL
        COMMENT 'REGISTER, LOGIN, LOGIN_FAILED, SSO_REUSE, RELOGIN_REQUIRED, LOGOUT, REVOKE; insert-only, never update',
    USER_ID VARCHAR(36)
        COMMENT 'NULL when the user could not be identified (e.g. LOGIN_FAILED for unknown email)',
    APP_ID VARCHAR(36)
        COMMENT 'App that initiated the event, if any',
    BROWSER_SESSION_ID VARCHAR(36),
    PROVIDER_CODE VARCHAR(30),
    IP_ADDRESS VARCHAR(45),
    USER_AGENT VARCHAR(1000),
    EVENT_AT TIMESTAMP_LTZ NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    DETAILS VARIANT
        COMMENT 'Extra JSON context (failure reason, fingerprint mismatch, etc.). Never include passwords or raw tokens',
    CONSTRAINT PK_AUTH_EVENTS PRIMARY KEY (EVENT_ID)
)
COMMENT = 'EVENT_TYPE: REGISTER, LOGIN, LOGIN_FAILED, SSO_REUSE, RELOGIN_REQUIRED, LOGOUT, REVOKE';
