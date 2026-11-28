-- +goose Up
-- Baseline: extensions and the helpers every tenant-scoped table's
-- row-level security policy uses (docs/05-data-model.md §3).

CREATE EXTENSION IF NOT EXISTS citext;

-- app_scope() is the request scope set with SET LOCAL app.scope:
-- 'tenant', 'account' or 'platform'. NULL when unset, which no policy allows.
CREATE FUNCTION app_scope() RETURNS text
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT nullif(current_setting('app.scope', true), '') $$;

-- app_tenant_id() is the Active Tenant set with SET LOCAL app.tenant_id.
-- NULL when unset, so a missing setting matches no tenant row.
CREATE FUNCTION app_tenant_id() RETURNS uuid
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;

-- tenant_visible(tenant_id) is the USING/WITH CHECK expression of the
-- standard policy. Every tenant-scoped table gets (docs/05-data-model.md §3):
--   ALTER TABLE <t> ENABLE ROW LEVEL SECURITY;
--   ALTER TABLE <t> FORCE ROW LEVEL SECURITY;
--   CREATE POLICY tenant_isolation ON <t>
--     USING (public.tenant_visible(tenant_id))
--     WITH CHECK (public.tenant_visible(tenant_id));
-- Calls are schema-qualified so a role that can create objects in another
-- schema on the search_path cannot shadow them.
CREATE FUNCTION tenant_visible(row_tenant uuid) RETURNS boolean
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT public.app_scope() IN ('platform', 'account')
            OR (public.app_scope() = 'tenant' AND row_tenant = public.app_tenant_id()) $$;

-- +goose Down
DROP FUNCTION tenant_visible(uuid);
DROP FUNCTION app_tenant_id();
DROP FUNCTION app_scope();
-- citext is left installed: later migrations' Down steps may still need it.
