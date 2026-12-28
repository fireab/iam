-- +goose Up
-- Consents (docs/05 §2.4, 123ru7v3cjh): the scopes an Account agreed a
-- Third-party Client may have in one Tenant. Withdrawing deletes the row.
CREATE TABLE consents (
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scopes      text[] NOT NULL,
  granted_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT consents_pkey PRIMARY KEY (account_id, client_id, tenant_id)
);
CREATE INDEX consents_client ON consents (client_id);
CREATE INDEX consents_tenant ON consents (tenant_id);
ALTER TABLE consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE consents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON consents
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE consents;
