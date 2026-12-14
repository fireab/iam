-- +goose Up
-- Tenant and Client Policy (docs/06, docs/05 §2.3, 123ru7v3chh).
-- tenant_policies exists since 00012 (one row per Tenant, '{}' = the
-- platform defaults). client_policies holds a Client's overrides, which may
-- only be stricter: one row per Client and Tenant. A Platform Client may
-- also have one row without a Tenant that applies in every Tenant; a Tenant
-- Client's rows always name its own Tenant (trigger below).
CREATE TABLE client_policies (
  client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id  uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- NULL: every Tenant (Platform Clients only)
  version    int NOT NULL DEFAULT 1,                          -- only grows: rows are cleared to '{}', never deleted
  policy     jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(policy) = 'object'),
  updated_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT client_policies_client_tenant UNIQUE NULLS NOT DISTINCT (client_id, tenant_id)
);
CREATE INDEX client_policies_tenant ON client_policies (tenant_id);

-- A Tenant writes only its own rows. The rows without a Tenant are platform
-- configuration: readable in any Tenant's scope (they apply there), written
-- only in platform scope. Permissive policies combine with OR per command,
-- so the second one adds reading only.
ALTER TABLE client_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON client_policies
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));
CREATE POLICY platform_rows_readable ON client_policies FOR SELECT
  USING (tenant_id IS NULL AND public.app_scope() = 'tenant' AND public.app_tenant_id() IS NOT NULL);

-- client_policies_guard: a Tenant Client's policy names its own Tenant; a
-- row without a Tenant is for Platform Clients only.
-- +goose StatementBegin
CREATE FUNCTION client_policies_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  owner uuid;
BEGIN
  SELECT owner_tenant_id INTO owner FROM clients WHERE id = NEW.client_id;
  IF NOT FOUND THEN
    RETURN NEW; -- the foreign key refuses the row
  END IF;
  IF owner IS NOT NULL AND NEW.tenant_id IS DISTINCT FROM owner THEN
    RAISE EXCEPTION 'a Tenant Client''s policy must name its own Tenant'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER client_policies_guard BEFORE INSERT OR UPDATE ON client_policies
  FOR EACH ROW EXECUTE FUNCTION client_policies_guard();

-- +goose Down
DROP TABLE client_policies;
DROP FUNCTION client_policies_guard();
