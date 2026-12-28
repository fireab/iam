-- +goose Up
-- Claim Mapping (docs/05 §2.3, 123ru7v3cjg): which profile fields, Tenant
-- Attributes, Roles, Permissions and fixed values appear in a Client's
-- tokens and userinfo, under which names, behind which scopes. A row
-- without a Tenant applies in every Tenant (Platform Clients only); a
-- Tenant's own row for the same claim replaces it there.
CREATE TYPE claim_source AS ENUM ('profile', 'attribute', 'roles', 'permissions', 'static');

CREATE TABLE claim_mappings (
  id              uuid PRIMARY KEY,
  client_id       uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id       uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- NULL: every Tenant (Platform Clients only)
  claim_name      text NOT NULL,                  -- employee_id
  source          claim_source NOT NULL,
  source_key      text,                           -- the profile field or attribute key
  static_value    jsonb,
  required_scope  text NOT NULL,                  -- the claim appears only when it was granted
  in_id_token     boolean NOT NULL DEFAULT false,
  in_access_token boolean NOT NULL DEFAULT true,
  in_userinfo     boolean NOT NULL DEFAULT true,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT claim_mappings_claim UNIQUE NULLS NOT DISTINCT (client_id, tenant_id, claim_name),
  CONSTRAINT claim_mappings_source_key CHECK ((source IN ('profile', 'attribute')) = (source_key IS NOT NULL)),
  CONSTRAINT claim_mappings_static CHECK ((source = 'static') = (static_value IS NOT NULL))
);
CREATE INDEX claim_mappings_tenant ON claim_mappings (tenant_id);

-- As client_policies (00015): a Tenant writes only its own rows and reads
-- the platform's, which apply there too.
ALTER TABLE claim_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE claim_mappings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON claim_mappings
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));
CREATE POLICY platform_rows_readable ON claim_mappings FOR SELECT
  USING (tenant_id IS NULL AND public.app_scope() = 'tenant' AND public.app_tenant_id() IS NOT NULL);

-- claim_mappings_guard: a Tenant Client's rows name its own Tenant.
-- +goose StatementBegin
CREATE FUNCTION claim_mappings_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  owner uuid;
BEGIN
  SELECT owner_tenant_id INTO owner FROM clients WHERE id = NEW.client_id;
  IF NOT FOUND THEN
    RETURN NEW; -- the foreign key refuses the row
  END IF;
  IF owner IS NOT NULL AND NEW.tenant_id IS DISTINCT FROM owner THEN
    RAISE EXCEPTION 'a Tenant Client''s claim mapping must name its own Tenant'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER claim_mappings_guard BEFORE INSERT OR UPDATE ON claim_mappings
  FOR EACH ROW EXECUTE FUNCTION claim_mappings_guard();

-- +goose Down
DROP TABLE claim_mappings;
DROP FUNCTION claim_mappings_guard();
DROP TYPE claim_source;
