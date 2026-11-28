-- name: ServerVersionNum :one
-- The PostgreSQL server version as an integer (160004 = 16.4).
SELECT current_setting('server_version_num')::int AS version_num;

-- name: CurrentScope :one
-- The RLS scope and Active Tenant of the current transaction (for tests and
-- diagnostics). Both are empty strings when unset.
SELECT coalesce(app_scope(), '')::text AS scope,
       coalesce(app_tenant_id()::text, '')::text AS tenant_id;
