-- +goose Up
-- What the Management API needs to change a Tenant's configuration
-- (docs/07 §3, 123ru7v3k7g): a version for each resource that has an ETag,
-- and the Tenants' logos.
ALTER TABLE tenant_attribute_defs     ADD COLUMN version bigint NOT NULL DEFAULT 1;
ALTER TABLE roles                     ADD COLUMN version bigint NOT NULL DEFAULT 1;
ALTER TABLE permissions               ADD COLUMN version bigint NOT NULL DEFAULT 1;
ALTER TABLE tenant_client_enablements ADD COLUMN version bigint NOT NULL DEFAULT 1;
ALTER TABLE notification_templates    ADD COLUMN version bigint NOT NULL DEFAULT 1;

CREATE TABLE assets (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  content_type text NOT NULL,
  bytes        bytea NOT NULL,             -- re-encoded by the IAM, never as uploaded
  created_at   timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT assets_content_type CHECK (content_type IN ('image/png', 'image/jpeg')),
  CONSTRAINT assets_size CHECK (octet_length(bytes) BETWEEN 1 AND 262144)
);
CREATE INDEX assets_tenant ON assets (tenant_id);
ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE assets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON assets
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE assets;
ALTER TABLE notification_templates    DROP COLUMN version;
ALTER TABLE tenant_client_enablements DROP COLUMN version;
ALTER TABLE permissions               DROP COLUMN version;
ALTER TABLE roles                     DROP COLUMN version;
ALTER TABLE tenant_attribute_defs     DROP COLUMN version;
