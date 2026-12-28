-- +goose Up
-- Tenant Attribute definitions (docs/05 §2.2, 123ru7v3cjf). The values are
-- in memberships.attributes (00012), checked against these definitions by
-- the application on every write (internal/tenancy/attributes.go).
CREATE TYPE attr_type AS ENUM ('string', 'number', 'bool', 'enum', 'date');

CREATE TABLE tenant_attribute_defs (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key           text NOT NULL,                  -- employee_id; never changes
  type          attr_type NOT NULL,
  enum_values   text[],                         -- for enum only
  required      boolean NOT NULL DEFAULT false, -- when a Membership is created
  user_editable boolean NOT NULL DEFAULT false, -- by the Member
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT tenant_attribute_defs_tenant_key UNIQUE (tenant_id, key),
  CONSTRAINT tenant_attribute_defs_enum CHECK ((type = 'enum') = (enum_values IS NOT NULL))
);

ALTER TABLE tenant_attribute_defs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_attribute_defs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_attribute_defs
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE tenant_attribute_defs;
DROP TYPE attr_type;
