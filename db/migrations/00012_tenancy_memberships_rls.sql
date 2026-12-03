-- +goose Up
-- Multi-tenancy in the database (docs/05-data-model.md §2.2 and §3,
-- ADR 0002, ADR 0006): Memberships link global Accounts to Tenants, each
-- Tenant gets its Policy row and Client enablements, and row-level security
-- covers every table that carries a tenant_id, the Tenants themselves and
-- the audit partitions. clients (owner_tenant_id) stays without tenant RLS:
-- the protocol path reads Clients before any Tenant is known (docs/05 §3).

-- The Tenant's own row: a tenant-scoped transaction sees only its Tenant.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
  USING (public.tenant_visible(id)) WITH CHECK (public.tenant_visible(id));

-- Policy JSON (docs/06); one row per Tenant, the empty Policy until M3
-- gives it a schema. tenancy.CreateTenant writes it with the Tenant.
CREATE TABLE tenant_policies (
  tenant_id  uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  version    int NOT NULL DEFAULT 1,
  policy     jsonb NOT NULL DEFAULT '{}',
  updated_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT tenant_policies_object CHECK (jsonb_typeof(policy) = 'object')
);
INSERT INTO tenant_policies (tenant_id) SELECT id FROM tenants;

CREATE TYPE membership_status AS ENUM ('pending', 'active', 'suspended');

CREATE TABLE memberships (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  status     membership_status NOT NULL DEFAULT 'pending',
  attributes jsonb NOT NULL DEFAULT '{}',   -- Tenant Attribute values (schema in M4)
  added_by   uuid,                          -- Account or Client that added it
  added_via  text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT memberships_tenant_account UNIQUE (tenant_id, account_id),
  CONSTRAINT memberships_added_via CHECK (added_via IN ('invitation', 'api', 'platform_admin', 'seed', 'migration')),
  CONSTRAINT memberships_attributes_object CHECK (jsonb_typeof(attributes) = 'object')
);
CREATE INDEX memberships_account ON memberships (account_id);
CREATE INDEX memberships_attr_gin ON memberships USING gin (attributes jsonb_path_ops);

-- No data loss for the M1 Tenant: every Account that already holds a Grant
-- in a Tenant becomes an active Member of it. IDs are uuid v7 like the
-- app's (docs/05: time-ordered keys), stamped with the first Grant's time:
-- the 48-bit millisecond time, then version 7 and the RFC 9562 variant
-- over random bits.
INSERT INTO memberships (id, tenant_id, account_id, status, added_via, created_at)
SELECT encode(set_bit(set_bit(overlay(uuid_send(gen_random_uuid())
         PLACING substring(int8send((extract(epoch FROM g.first_at) * 1000)::bigint) FROM 3) FROM 1 FOR 6),
         52, 1), 53, 1), 'hex')::uuid,
       g.tenant_id, g.account_id, 'active', 'migration', g.first_at
FROM (SELECT tenant_id, account_id, min(created_at) AS first_at FROM grants GROUP BY tenant_id, account_id) g
ON CONFLICT ON CONSTRAINT memberships_tenant_account DO NOTHING;
-- Accounts without a Grant (never signed in to a Client) get no
-- Membership here; `iam seed` adds the dev ones.

-- A Platform Client is usable in a Tenant once enabled there (docs/05 §2.3).
CREATE TABLE tenant_client_enablements (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  enabled    boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT tenant_client_enablements_pkey PRIMARY KEY (tenant_id, client_id)
);
CREATE INDEX tenant_client_enablements_client ON tenant_client_enablements (client_id);

ALTER TABLE tenant_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_policies
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memberships
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));
ALTER TABLE tenant_client_enablements ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_client_enablements FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_client_enablements
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));

-- Audit partitions: PostgreSQL applies RLS per table, so a query naming a
-- partition directly skips the parent's policy. audit_restrict_grants()
-- (run after every partition is created) now also gives each partition the
-- tenant policy.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_restrict_grants() RETURNS void
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  tbl regclass;
  r   record;
BEGIN
  FOR tbl IN
    SELECT 'audit_events'::regclass
    UNION ALL
    SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'audit_events'::regclass
  LOOP
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM PUBLIC', tbl);
    FOR r IN
      SELECT DISTINCT grantee FROM information_schema.role_table_grants
      WHERE table_schema = 'public' AND table_name = tbl::text
        AND privilege_type IN ('UPDATE', 'DELETE', 'TRUNCATE')
        AND grantee <> (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = tbl)
    LOOP
      EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM %I', tbl, r.grantee);
    END LOOP;
    IF tbl <> 'audit_events'::regclass THEN
      EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
      EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
      IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = tbl AND polname = 'tenant_isolation') THEN
        EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id))', tbl);
      END IF;
    END IF;
  END LOOP;

  REVOKE EXECUTE ON FUNCTION audit_ensure_partitions(int) FROM PUBLIC;
  FOR r IN
    SELECT DISTINCT grantee FROM information_schema.role_table_grants
    WHERE table_schema = 'public' AND table_name = 'audit_events' AND privilege_type = 'INSERT'
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION audit_ensure_partitions(int) TO %I', r.grantee);
  END LOOP;
END $$;
-- +goose StatementEnd

SELECT audit_restrict_grants();

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE
  tbl regclass;
BEGIN
  FOR tbl IN SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'audit_events'::regclass LOOP
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %s', tbl);
    EXECUTE format('ALTER TABLE %s NO FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %s DISABLE ROW LEVEL SECURITY', tbl);
  END LOOP;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_restrict_grants() RETURNS void
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  tbl regclass;
  r   record;
BEGIN
  FOR tbl IN
    SELECT 'audit_events'::regclass
    UNION ALL
    SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'audit_events'::regclass
  LOOP
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM PUBLIC', tbl);
    FOR r IN
      SELECT DISTINCT grantee FROM information_schema.role_table_grants
      WHERE table_schema = 'public' AND table_name = tbl::text
        AND privilege_type IN ('UPDATE', 'DELETE', 'TRUNCATE')
        AND grantee <> (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = tbl)
    LOOP
      EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM %I', tbl, r.grantee);
    END LOOP;
  END LOOP;

  REVOKE EXECUTE ON FUNCTION audit_ensure_partitions(int) FROM PUBLIC;
  FOR r IN
    SELECT DISTINCT grantee FROM information_schema.role_table_grants
    WHERE table_schema = 'public' AND table_name = 'audit_events' AND privilege_type = 'INSERT'
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION audit_ensure_partitions(int) TO %I', r.grantee);
  END LOOP;
END $$;
-- +goose StatementEnd

DROP TABLE tenant_client_enablements;
DROP TABLE memberships;
DROP TYPE membership_status;
DROP TABLE tenant_policies;
DROP POLICY tenant_isolation ON tenants;
ALTER TABLE tenants NO FORCE ROW LEVEL SECURITY;
ALTER TABLE tenants DISABLE ROW LEVEL SECURITY;
