-- Seed supported identity providers (idempotent).
MERGE INTO APPS.USERS.IDENTITY_PROVIDERS T
USING (
    SELECT * FROM VALUES
        ('LOCAL',     'PASSWORD', 'Email and password', NULL),
        ('GOOGLE',    'OIDC',     'Google',    'https://accounts.google.com'),
        ('FACEBOOK',  'OIDC',     'Facebook',  'https://www.facebook.com'),
        ('MICROSOFT', 'OIDC',     'Microsoft', 'https://login.microsoftonline.com/common/v2.0'),
        ('APPLE',     'OIDC',     'Apple',     'https://appleid.apple.com')
    AS V (PROVIDER_CODE, PROVIDER_TYPE, NAME, ISSUER_URL)
) S
ON T.PROVIDER_CODE = S.PROVIDER_CODE
WHEN MATCHED THEN UPDATE SET
    PROVIDER_TYPE = S.PROVIDER_TYPE, NAME = S.NAME, ISSUER_URL = S.ISSUER_URL
WHEN NOT MATCHED THEN INSERT (PROVIDER_CODE, PROVIDER_TYPE, NAME, ISSUER_URL)
    VALUES (S.PROVIDER_CODE, S.PROVIDER_TYPE, S.NAME, S.ISSUER_URL);
