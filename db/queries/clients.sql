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

-- name: ListClientRedirectURIs :many
SELECT uri FROM client_redirect_uris WHERE client_id = @client_id ORDER BY uri;

-- name: ListClientJWKs :many
SELECT kid, jwk FROM client_jwks WHERE client_id = @client_id ORDER BY kid;

-- name: ListActiveClientSecretHashes :many
SELECT secret_hash FROM client_secrets
WHERE client_id = @client_id AND (expires_at IS NULL OR expires_at > now());

-- name: UseClientAssertion :execrows
-- Records a private_key_jwt jti; 0 rows means it was used before.
INSERT INTO used_client_assertions (client_id, jti, expires_at)
VALUES (@client_id, @jti, @expires_at)
ON CONFLICT DO NOTHING;

-- name: PurgeUsedClientAssertions :execrows
-- The margin covers clock differences between app servers and the database.
DELETE FROM used_client_assertions WHERE expires_at < now() - interval '5 minutes';

-- name: EnableClientInTenant :execrows
-- Enables a Platform Client in the transaction's Tenant (RLS). No row is
-- affected when it was enabled already, so concurrent calls change it once.
INSERT INTO tenant_client_enablements (tenant_id, client_id, enabled)
VALUES (@tenant_id, @client_id, true)
ON CONFLICT (tenant_id, client_id) DO UPDATE SET enabled = true, updated_at = now()
WHERE NOT tenant_client_enablements.enabled;

-- name: DisableClientInTenant :execrows
-- Disables it; no row is affected when it was not enabled.
UPDATE tenant_client_enablements SET enabled = false, updated_at = now()
WHERE tenant_id = @tenant_id AND client_id = @client_id AND enabled;

-- name: ListPlatformClients :many
-- Every Platform Client that is enabled globally, with its enablement in
-- the Tenant (false when it has no row there).
SELECT c.client_id, COALESCE(e.enabled, false)::boolean AS tenant_enabled
FROM clients c
LEFT JOIN tenant_client_enablements e ON e.client_id = c.id AND e.tenant_id = @tenant_id
WHERE c.owner = 'platform' AND c.enabled
ORDER BY c.client_id;

-- name: InsertServiceClientSettings :exec
INSERT INTO service_client_settings (client_id, tenant_id, api_scopes, onboarding_methods)
VALUES (@client_id, @tenant_id, @api_scopes, @onboarding_methods);

-- name: GetServiceClientSettings :one
SELECT * FROM service_client_settings WHERE client_id = @client_id;
