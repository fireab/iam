-- +goose Up
-- Grants and refresh tokens (docs/05-data-model.md §2.4, docs/04 F5).
-- A Grant is one IAM Session's authorization of one Client in one Tenant;
-- its refresh tokens rotate on every use. Both are tenant-scoped: row-level
-- security as for every tenant table (docs/05 §3).

CREATE TABLE grants (
  id             uuid PRIMARY KEY,
  session_id     uuid NOT NULL REFERENCES iam_sessions(id) ON DELETE CASCADE,
  account_id     uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  client_id      uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scopes         text[] NOT NULL,
  status         session_status NOT NULL DEFAULT 'active',
  expires_at     timestamptz NOT NULL,
  revoked_at     timestamptz,
  revoked_reason text,
  last_used_at   timestamptz NOT NULL DEFAULT now(),  -- touched on every refresh
  created_at     timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT grants_session_client_tenant UNIQUE (session_id, client_id, tenant_id)
);
CREATE INDEX grants_tenant_account_active ON grants (tenant_id, account_id) WHERE status = 'active';

CREATE TABLE refresh_tokens (
  id              uuid PRIMARY KEY,
  grant_id        uuid NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  tenant_id       uuid NOT NULL,
  token_hash      bytea NOT NULL,
  parent_id       uuid REFERENCES refresh_tokens(id) ON DELETE SET NULL, -- previous token in the rotation chain
  used_at         timestamptz,
  revoked_at      timestamptz,
  expires_at      timestamptz NOT NULL,   -- the family's absolute end (30 d)
  idle_expires_at timestamptz NOT NULL,   -- 7 d after this token was issued
  created_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT refresh_tokens_token_hash_unique UNIQUE (token_hash),
  CONSTRAINT refresh_tokens_token_hash_len CHECK (length(token_hash) = 32)
);
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);

ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON grants
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));

ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON refresh_tokens
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE refresh_tokens;
DROP TABLE grants;
