-- +goose Up
-- Active Tenant resolution step 3 (docs/03 §5): the Tenant an Account last
-- signed in to with a Client. Written when a login resolves its Tenant,
-- never by refreshes, so background token activity cannot outvote the
-- user's last choice.
CREATE TABLE last_used_tenants (
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT last_used_tenants_pkey PRIMARY KEY (account_id, client_id)
);
CREATE INDEX last_used_tenants_tenant ON last_used_tenants (tenant_id);
ALTER TABLE last_used_tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE last_used_tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON last_used_tenants
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE last_used_tenants;
