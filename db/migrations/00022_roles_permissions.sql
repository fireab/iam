-- +goose Up
-- Permissions and Roles per Client, Role assignment on Memberships
-- (docs/05 §2.3, ADR 0004, 123ru7v3cje). A Client declares Permissions and
-- bundles them in Roles. tenant_id is the Client's owner Tenant, NULL for a
-- Platform Client (client_owned_guard). With row-level security on it, a
-- Tenant defines Roles of its own Tenant Clients only, the Platform those of
-- Platform Clients.
CREATE TABLE permissions (
  id          uuid PRIMARY KEY,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,  -- the API that declares it
  tenant_id   uuid REFERENCES tenants(id) ON DELETE CASCADE,           -- the Client's owner; NULL: Platform Client
  name        text NOT NULL,                                           -- inventory:write
  description text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT permissions_client_name UNIQUE (client_id, name),
  CONSTRAINT permissions_id_client UNIQUE (id, client_id)              -- for role_permissions
);
CREATE INDEX permissions_tenant ON permissions (tenant_id);

CREATE TABLE roles (
  id          uuid PRIMARY KEY,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id   uuid REFERENCES tenants(id) ON DELETE CASCADE,           -- as in permissions
  name        text NOT NULL,
  description text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT roles_client_name UNIQUE (client_id, name),
  CONSTRAINT roles_id_client UNIQUE (id, client_id)
);
CREATE INDEX roles_tenant ON roles (tenant_id);

-- client_id is in both foreign keys: a Role holds its own Client's
-- Permissions only.
CREATE TABLE role_permissions (
  role_id       uuid NOT NULL,
  permission_id uuid NOT NULL,
  client_id     uuid NOT NULL,
  tenant_id     uuid REFERENCES tenants(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id),
  CONSTRAINT role_permissions_role FOREIGN KEY (role_id, client_id) REFERENCES roles (id, client_id) ON DELETE CASCADE,
  CONSTRAINT role_permissions_permission FOREIGN KEY (permission_id, client_id) REFERENCES permissions (id, client_id) ON DELETE CASCADE
);
CREATE INDEX role_permissions_permission_id ON role_permissions (permission_id);
CREATE INDEX role_permissions_tenant ON role_permissions (tenant_id);

-- The Membership's Tenant is part of the foreign key: tenant_id cannot
-- differ from it.
ALTER TABLE memberships ADD CONSTRAINT memberships_id_tenant UNIQUE (id, tenant_id);
CREATE TABLE membership_roles (
  membership_id uuid NOT NULL,
  role_id       uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  tenant_id     uuid NOT NULL,
  assigned_by   uuid,                                                  -- Account or Client that assigned it
  assigned_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (membership_id, role_id),
  CONSTRAINT membership_roles_membership FOREIGN KEY (membership_id, tenant_id) REFERENCES memberships (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX membership_roles_role ON membership_roles (role_id);
CREATE INDEX membership_roles_tenant ON membership_roles (tenant_id);

ALTER TABLE permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE permissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON permissions
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));
ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON roles
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));
ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_permissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON role_permissions
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));
ALTER TABLE membership_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE membership_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON membership_roles
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));

-- Platform Clients' Roles and Permissions are readable in every Tenant's
-- scope (Tenants assign those Roles), but not writable there.
CREATE POLICY platform_rows_readable ON permissions FOR SELECT
  USING (tenant_id IS NULL AND public.app_scope() = 'tenant' AND public.app_tenant_id() IS NOT NULL);
CREATE POLICY platform_rows_readable ON roles FOR SELECT
  USING (tenant_id IS NULL AND public.app_scope() = 'tenant' AND public.app_tenant_id() IS NOT NULL);
CREATE POLICY platform_rows_readable ON role_permissions FOR SELECT
  USING (tenant_id IS NULL AND public.app_scope() = 'tenant' AND public.app_tenant_id() IS NOT NULL);

-- client_owned_guard: tenant_id names the Client's owner. Without it a
-- Tenant could write a Role under its own tenant_id for a Platform Client
-- or for another Tenant's Client. A row never moves to another Client: its
-- assignments would silently mean something else.
-- +goose StatementBegin
CREATE FUNCTION client_owned_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  owner uuid;
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.client_id <> OLD.client_id THEN
    RAISE EXCEPTION '% cannot move to another client', TG_TABLE_NAME
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT owner_tenant_id INTO owner FROM clients WHERE id = NEW.client_id;
  IF NOT FOUND THEN
    RETURN NEW; -- the foreign key refuses the row
  END IF;
  IF NEW.tenant_id IS DISTINCT FROM owner THEN
    RAISE EXCEPTION '% must name the owner of its client', TG_TABLE_NAME
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER client_owned_guard BEFORE INSERT OR UPDATE ON permissions
  FOR EACH ROW EXECUTE FUNCTION client_owned_guard();
CREATE TRIGGER client_owned_guard BEFORE INSERT OR UPDATE ON roles
  FOR EACH ROW EXECUTE FUNCTION client_owned_guard();
CREATE TRIGGER client_owned_guard BEFORE INSERT OR UPDATE ON role_permissions
  FOR EACH ROW EXECUTE FUNCTION client_owned_guard();

-- membership_roles_guard: a Membership holds Roles of its own Tenant's
-- Clients or of Platform Clients. The foreign key does not see row-level
-- security, so a Role this scope cannot see is refused here.
-- +goose StatementBegin
CREATE FUNCTION membership_roles_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM roles r WHERE r.id = NEW.role_id
                 AND (r.tenant_id IS NULL OR r.tenant_id = NEW.tenant_id)) THEN
    RAISE EXCEPTION 'role is not assignable in this tenant'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER membership_roles_guard BEFORE INSERT OR UPDATE ON membership_roles
  FOR EACH ROW EXECUTE FUNCTION membership_roles_guard();

-- +goose Down
DROP TABLE membership_roles;
ALTER TABLE memberships DROP CONSTRAINT memberships_id_tenant;
DROP TABLE role_permissions;
DROP TABLE roles;
DROP TABLE permissions;
DROP FUNCTION membership_roles_guard();
DROP FUNCTION client_owned_guard();
