-- name: InsertTenant :one
INSERT INTO tenants (id, slug, name) VALUES (@id, @slug, @name)
RETURNING *;

-- name: GetTenantBySlug :one
SELECT * FROM tenants WHERE slug = @slug;

-- name: InsertClient :one
INSERT INTO clients (
  id, client_id, owner, owner_tenant_id, type, name, first_party, development,
  token_endpoint_auth, post_logout_redirect_uris, allowed_scopes, pkce_optional
) VALUES (
  @id, @client_id, @owner, @owner_tenant_id, @type, @name, @first_party, @development,
  @token_endpoint_auth, @post_logout_redirect_uris, @allowed_scopes, @pkce_optional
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
