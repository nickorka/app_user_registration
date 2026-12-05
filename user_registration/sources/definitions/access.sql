{% set tables = ['APPLICATIONS', 'USERS', 'IDENTITY_PROVIDERS', 'USER_IDENTITIES', 'USER_PASSWORDS',
                 'USER_APP_ACCESS', 'BROWSER_SESSIONS', 'APP_SESSIONS', 'AUTH_CODES', 'AUTH_EVENTS'] %}
{% set views = ['V_ACTIVE_BROWSER_SESSIONS', 'V_USER_APP_SESSIONS'] %}

-- Auth service: reads and writes users, identities and sessions.
DEFINE DATABASE ROLE APPS.USERS_RW
    COMMENT = 'Read/write access for the authentication service';

-- Reporting / support: read-only views and audit log (no password hashes or tokens).
DEFINE DATABASE ROLE APPS.USERS_RO
    COMMENT = 'Read-only access to session views and auth audit';

GRANT USAGE ON SCHEMA APPS.USERS TO DATABASE ROLE APPS.USERS_RW;
GRANT USAGE ON SCHEMA APPS.USERS TO DATABASE ROLE APPS.USERS_RO;

{% for t in tables %}
GRANT SELECT, INSERT, UPDATE ON TABLE APPS.USERS.{{ t }} TO DATABASE ROLE APPS.USERS_RW;
{% endfor %}

{% for v in views %}
GRANT SELECT ON VIEW APPS.USERS.{{ v }} TO DATABASE ROLE APPS.USERS_RW;
GRANT SELECT ON VIEW APPS.USERS.{{ v }} TO DATABASE ROLE APPS.USERS_RO;
{% endfor %}

GRANT SELECT ON TABLE APPS.USERS.AUTH_EVENTS TO DATABASE ROLE APPS.USERS_RO;
