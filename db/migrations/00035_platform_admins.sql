-- +goose Up
-- The Platform console (docs/08 §6, ADR 0005, 123ru7v3che).

-- Who is a Platform Admin. No Tenant's request sees it, and only code that
-- works for the Platform changes it.
CREATE TABLE platform_admins (
  account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  granted_by uuid,                       -- the Platform Admin's Account; NULL: the first one
  granted_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE platform_admins ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_admins FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_only ON platform_admins
  USING (public.app_scope() = 'platform') WITH CHECK (public.app_scope() = 'platform');
CREATE POLICY account_reads ON platform_admins FOR SELECT
  USING (public.app_scope() = 'account');

-- Set on the IAM Sessions of the Platform console only: why the Platform Admin
-- signed in. Such a session opens nothing else, and no other opens the console.
ALTER TABLE iam_sessions ADD COLUMN platform_reason text
  CHECK (char_length(platform_reason) BETWEEN 1 AND 500);

-- A Tenant Admin is told what a Platform Admin does to the Tenant.
ALTER TABLE memberships ADD COLUMN tenant_admin boolean NOT NULL DEFAULT false;
CREATE INDEX memberships_tenant_admins ON memberships (tenant_id) WHERE tenant_admin;

-- The ETag of a Tenant.
ALTER TABLE tenants ADD COLUMN version bigint NOT NULL DEFAULT 1;

-- Whether a passkey has asked for a PIN, fingerprint or face. Only such a one
-- signs in without a password, and so opens the console.
ALTER TABLE webauthn_credentials ADD COLUMN user_verified boolean NOT NULL DEFAULT false;

-- The global audit log is read by time.
CREATE INDEX audit_events_time ON audit_events (occurred_at DESC, id DESC);

-- +goose Down
DROP INDEX audit_events_time;
ALTER TABLE webauthn_credentials DROP COLUMN user_verified;
ALTER TABLE tenants DROP COLUMN version;
DROP INDEX memberships_tenant_admins;
ALTER TABLE memberships DROP COLUMN tenant_admin;
-- A session of the console must not become an ordinary one.
DELETE FROM iam_sessions WHERE platform_reason IS NOT NULL;
ALTER TABLE iam_sessions DROP COLUMN platform_reason;
DROP TABLE platform_admins;
