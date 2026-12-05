# CLAUDE.md

Guidance for AI coding agents working in this repository. See `README.md` for the data model and SSO flow.

## What this is

A Snowflake DCM project (`APPS.PUBLIC.APP_USERS`, target `ORKAS_DBA`) that declares the schema
`APPS.USERS`: shared users, login identities (password + OIDC), app access, and browser-bound SSO
sessions used by several web applications.

## Rules

- **Do not run `snow dcm` commands** (raw-analyze, plan, deploy, purge, drop). The user runs them.
  After editing definitions, give the exact commands to run.
- Use connection **`ORKAS_DBA`** for any Snowflake SQL (read-only exploration unless asked otherwise).
- Never define the project's parent containers (`APPS` database or `APPS.PUBLIC` schema).
- Definition files may contain only `DEFINE`, `GRANT`, `ATTACH`, and Jinja. Put data changes
  (INSERT/MERGE) in `post_deploy.sql`, which does not support Jinja.
- Always use fully qualified names: `APPS.USERS.<object>`.
- Removing a `DEFINE` drops the object (and its data) on next deploy. Flag this to the user.
- Tables can't be renamed, and columns can't be renamed, reordered or changed to an incompatible
  type in place. Only add columns, widen types, or drop columns.

## File layout

| File | Contents |
|---|---|
| `sources/definitions/definitions.sql` | `DEFINE SCHEMA APPS.USERS` and all tables |
| `sources/definitions/serve.sql` | Views |
| `sources/definitions/access.sql` | Database roles `APPS.USERS_RW` / `APPS.USERS_RO` and grants (Jinja lists `tables` / `views`) |
| `post_deploy.sql` | Idempotent seed of `IDENTITY_PROVIDERS` |

When adding a table or view, also add its name to the `tables` / `views` list in `access.sql`.

## Conventions

- Upper-case identifiers; IDs are `VARCHAR(36) DEFAULT UUID_STRING()`.
- Timestamps are `TIMESTAMP_LTZ` with `CREATED_AT` / `UPDATED_AT` / `LAST_SEEN_AT` naming.
- Soft delete or revoke uses `REVOKED_AT` / `UNLINKED_AT` columns, not row deletion.
- Declare PK/UNIQUE/FK constraints for documentation. Snowflake does not enforce them.
- Every table and view has a `COMMENT`. Enumerated values are listed in the comment.
- Store only hashes of passwords, session tokens and device fingerprints, never raw values.
- `APPS.USERS_RO` must never get access to `USER_PASSWORDS` or raw session tables.
