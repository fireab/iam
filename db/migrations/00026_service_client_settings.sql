-- +goose Up
-- Service Clients (docs/05 §2.3, 123ru7v3k7b): the Management API scopes a
-- Service Client may ask for, and the Onboarding Methods it may use (NULL:
-- all of the Tenant Policy's).
CREATE TABLE service_client_settings (
  client_id          uuid PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  api_scopes         text[] NOT NULL,
  onboarding_methods text[],
  -- A platform:* scope is for Platform Admins only (docs/03 §6).
  CONSTRAINT service_client_settings_scopes CHECK (api_scopes <@ ARRAY[
    'users:read', 'users:create', 'users:update', 'memberships:manage', 'roles:assign', 'sessions:revoke',
    'attributes:write', 'clients:manage', 'policy:manage', 'branding:manage', 'audit:read', 'webhooks:manage']),
  CONSTRAINT service_client_settings_methods CHECK (onboarding_methods <@ ARRAY['email_link', 'sms_code', 'temp_password'])
);
CREATE INDEX service_client_settings_tenant ON service_client_settings (tenant_id);

ALTER TABLE service_client_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_client_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON service_client_settings
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- A change bumps the Client's version, so no cached copy keeps old scopes.
CREATE TRIGGER service_client_settings_touch AFTER INSERT OR UPDATE OR DELETE ON service_client_settings
  FOR EACH ROW EXECUTE FUNCTION clients_touch_parent();

-- service_client_settings_guard: the row is a Service Client's and names
-- the Client's own Tenant.
-- +goose StatementBegin
CREATE FUNCTION service_client_settings_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  c record;
BEGIN
  SELECT type, owner_tenant_id INTO c FROM clients WHERE id = NEW.client_id;
  IF NOT FOUND THEN
    RETURN NEW; -- the foreign key refuses the row
  END IF;
  IF c.type <> 'service' OR c.owner_tenant_id IS DISTINCT FROM NEW.tenant_id THEN
    RAISE EXCEPTION 'service client settings must name a Service Client and its own Tenant'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER service_client_settings_guard BEFORE INSERT OR UPDATE ON service_client_settings
  FOR EACH ROW EXECUTE FUNCTION service_client_settings_guard();

-- A Service Client belongs to exactly one Tenant (GLOSSARY) and signs
-- nobody in (docs/03 §3, §4). clients_service_owner (00006) holds the first.
ALTER TABLE clients ADD CONSTRAINT clients_service CHECK (type <> 'service' OR (
  NOT first_party AND NOT development AND allowed_scopes = '{}'
  AND post_logout_redirect_uris = '{}' AND backchannel_logout_uri IS NULL
  AND token_endpoint_auth IN ('private_key_jwt', 'client_secret_basic')));

-- +goose Down
ALTER TABLE clients DROP CONSTRAINT clients_service;
DROP TABLE service_client_settings;
DROP FUNCTION service_client_settings_guard();
