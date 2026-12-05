-- Test applications for the auth test app (idempotent). Run once after the DCM deploy.
-- BASE_URL = where each app's client (client/server.js) is reachable by the browser.
-- Then set each app's secret: cd server; node scripts/app-secret.js APP_A (and APP_B).
MERGE INTO APPS.USERS.APPLICATIONS T
USING (
    SELECT * FROM VALUES
        ('APP_A', 'Test App A', 'http://localhost:5173'),
        ('APP_B', 'Test App B', 'http://localhost:5174')
    AS V (APP_CODE, NAME, BASE_URL)
) S
ON T.APP_CODE = S.APP_CODE
WHEN MATCHED THEN UPDATE SET NAME = S.NAME, BASE_URL = S.BASE_URL, UPDATED_AT = CURRENT_TIMESTAMP()
WHEN NOT MATCHED THEN INSERT (APP_CODE, NAME, BASE_URL) VALUES (S.APP_CODE, S.NAME, S.BASE_URL);
