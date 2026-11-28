-- Dev only: runs once when the Postgres volume is created.
-- The application connects as iam_app: not a superuser, not the table owner,
-- so row-level security applies to it (docs/05-data-model.md §3). Migrations
-- run as iam (the owner). Tables the owner creates later are granted to
-- iam_app automatically; tables that must not allow UPDATE/DELETE (audit_events)
-- revoke it in their own migration.
CREATE ROLE iam_app LOGIN PASSWORD 'iam_app' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE iam TO iam_app;
GRANT USAGE ON SCHEMA public TO iam_app;
ALTER DEFAULT PRIVILEGES FOR ROLE iam IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO iam_app;
ALTER DEFAULT PRIVILEGES FOR ROLE iam IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO iam_app;
