-- name: InsertTenant :one
INSERT INTO tenants (id, slug, name) VALUES (@id, @slug, @name)
RETURNING *;

-- name: GetTenantBySlug :one
SELECT * FROM tenants WHERE slug = @slug;

-- name: InsertClient :one
INSERT INTO clients (
  id, client_id, owner, owner_tenant_id, type, name, first_party, development,
  token_endpoint_auth, post_logout_redirect_uris, allowed_scopes, pkce_optional, backchannel_logout_uri,
  introspection_enabled
) VALUES (
  @id, @client_id, @owner, @owner_tenant_id, @type, @name, @first_party, @development,
  @token_endpoint_auth, @post_logout_redirect_uris, @allowed_scopes, @pkce_optional, sqlc.narg(backchannel_logout_uri),
  @introspection_enabled
)
RETURNING *;

-- name: InsertClientRedirectURI :exec
INSERT INTO client_redirect_uris (client_id, uri) VALUES (@client_id, @uri);

-- name: DeleteClientRedirectURIs :exec
DELETE FROM client_redirect_uris WHERE client_id = @client_id;

-- name: InsertClientSecret :exec
INSERT INTO client_secrets (id, client_id, secret_hash) VALUES (@id, @client_id, @secret_hash);

-- name: DeleteClientSecrets :exec
DELETE FROM client_secrets WHERE client_id = @client_id;

-- name: InsertClientJWK :exec
INSERT INTO client_jwks (id, client_id, kid, jwk) VALUES (@id, @client_id, @kid, @jwk);

-- name: GetClientVersion :one
-- The cheap lookup in front of the Redis cache.
SELECT version FROM clients WHERE client_id = @client_id;

-- name: GetClient :one
SELECT * FROM clients WHERE client_id = @client_id;

-- name: GetClientByID :one
SELECT * FROM clients WHERE id = @id;

-- name: ListRedirectURIsOfClients :many
SELECT client_id, uri FROM client_redirect_uris WHERE client_id = ANY(@client_ids::uuid[]) ORDER BY uri;

-- name: ListJWKsOfClients :many
SELECT client_id, kid, jwk FROM client_jwks WHERE client_id = ANY(@client_ids::uuid[]) ORDER BY kid;

-- name: ListTenantClients :many
-- A page of the Clients a Tenant owns.
SELECT * FROM clients
WHERE owner_tenant_id = @tenant_id::uuid AND id > @after::uuid
  AND (sqlc.narg(type)::client_type IS NULL OR type = sqlc.narg(type)::client_type)
ORDER BY id LIMIT @page_size;

-- name: ListClientsOfPlatform :many
-- A page of the Clients the Platform owns, disabled ones included.
SELECT * FROM clients WHERE owner = 'platform' AND id > @after::uuid ORDER BY id LIMIT @page_size;

-- name: LockClient :one
-- As LockTenantClient, whoever owns it (platform scope).
SELECT * FROM clients WHERE id = @id FOR NO KEY UPDATE;

-- name: ListTenantsUsingClient :many
-- Where a Platform Client is enabled.
SELECT tenant_id FROM tenant_client_enablements WHERE client_id = @client_id AND enabled ORDER BY tenant_id;

-- name: ListTenantsWithGrants :many
SELECT DISTINCT tenant_id FROM grants WHERE client_id = @client_id AND status = 'active' ORDER BY tenant_id;

-- name: LockTenantClient :one
-- For any change of a Client or of what it defines (Roles, Permissions): one
-- at a time. Members keep signing in meanwhile (their Grants only need the
-- row to stay).
SELECT * FROM clients WHERE id = @id AND owner_tenant_id = @tenant_id::uuid FOR NO KEY UPDATE;

-- name: HoldTenantClient :one
-- Keeps an enabled Client the Tenant owns from being changed until the
-- transaction ends.
SELECT id FROM clients WHERE id = @id AND owner_tenant_id = @tenant_id::uuid AND enabled FOR SHARE;

-- name: HoldEnablement :one
-- The same for a Platform Client's enablement in the Tenant.
SELECT client_id FROM tenant_client_enablements
WHERE tenant_id = @tenant_id AND client_id = @client_id AND enabled FOR SHARE;

-- name: UpdateClient :exec
UPDATE clients
SET name = @name, post_logout_redirect_uris = @post_logout_redirect_uris, allowed_scopes = @allowed_scopes,
    backchannel_logout_uri = sqlc.narg(backchannel_logout_uri), introspection_enabled = @introspection_enabled, enabled = @enabled,
    pkce_optional = @pkce_optional, first_party = @first_party
WHERE id = @id;

-- name: DeleteClient :execrows
DELETE FROM clients WHERE id = @id;

-- name: DeleteClientJWKs :exec
DELETE FROM client_jwks WHERE client_id = @client_id;

-- name: ListActiveClientSecretHashes :many
SELECT secret_hash FROM client_secrets
WHERE client_id = @client_id AND (expires_at IS NULL OR expires_at > now());

-- name: UseClientAssertion :execrows
-- Records a private_key_jwt jti; 0 rows means it was used before.
INSERT INTO used_client_assertions (client_id, jti, expires_at)
VALUES (@client_id, @jti, @expires_at)
ON CONFLICT DO NOTHING;

-- name: PurgeUsedClientAssertions :execrows
-- The caller leaves a margin for clock differences.
DELETE FROM used_client_assertions WHERE expires_at <= @before::timestamptz;

-- name: EnableClientInTenant :execrows
-- Enables a Platform Client in the transaction's Tenant (RLS). No row is
-- affected when it was enabled already, so concurrent calls change it once.
INSERT INTO tenant_client_enablements (tenant_id, client_id, enabled)
VALUES (@tenant_id, @client_id, true)
ON CONFLICT (tenant_id, client_id) DO UPDATE SET enabled = true, version = tenant_client_enablements.version + 1, updated_at = now()
WHERE NOT tenant_client_enablements.enabled;

-- name: DisableClientInTenant :execrows
-- Disables it; no row is affected when it was not enabled.
UPDATE tenant_client_enablements SET enabled = false, version = version + 1, updated_at = now()
WHERE tenant_id = @tenant_id AND client_id = @client_id AND enabled;

-- name: ListPlatformClients :many
-- A page of the Platform Clients that are enabled globally, with their
-- enablement in the Tenant (false, version 0 without a row there).
SELECT c.id, c.client_id, c.name, c.type, COALESCE(e.enabled, false)::boolean AS tenant_enabled,
       COALESCE(e.version, 0)::bigint AS enablement_version
FROM clients c
LEFT JOIN tenant_client_enablements e ON e.client_id = c.id AND e.tenant_id = @tenant_id
WHERE c.owner = 'platform' AND c.enabled AND c.id > @after::uuid
ORDER BY c.id LIMIT @page_size;

-- name: LockEnablement :one
SELECT enabled, version FROM tenant_client_enablements
WHERE tenant_id = @tenant_id AND client_id = @client_id FOR UPDATE;

-- name: GetEnablement :one
SELECT enabled, version FROM tenant_client_enablements
WHERE tenant_id = @tenant_id AND client_id = @client_id;

-- name: InsertServiceClientSettings :exec
INSERT INTO service_client_settings (client_id, tenant_id, api_scopes, onboarding_methods)
VALUES (@client_id, @tenant_id, @api_scopes, @onboarding_methods);

-- name: UpdateServiceClientSettings :exec
UPDATE service_client_settings SET api_scopes = @api_scopes, onboarding_methods = @onboarding_methods WHERE client_id = @client_id;

-- name: ListServiceSettingsOfClients :many
SELECT * FROM service_client_settings WHERE client_id = ANY(@client_ids::uuid[]);
