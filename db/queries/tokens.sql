-- name: UpsertGrant :one
-- One Grant per (IAM Session, Client, Tenant): a new code exchange of the
-- same session for the same Client renews it, also after the Client itself
-- revoked it (RFC 7009): the user signed in to that Client again. Grants
-- revoked for any other reason (logout, refresh token reuse, admins) are
-- never revived (no row comes back). The caller also checks the session is
-- still active.
INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
VALUES (@id, @session_id, @account_id, @client_id, @tenant_id, @scopes, @expires_at)
ON CONFLICT (session_id, client_id, tenant_id) DO UPDATE
SET scopes = EXCLUDED.scopes, expires_at = EXCLUDED.expires_at, last_used_at = now(),
    status = 'active', revoked_at = NULL, revoked_reason = NULL
WHERE grants.status = 'active' OR grants.revoked_reason = 'revoked_by_client'
RETURNING *;

-- name: TouchGrant :exec
UPDATE grants SET last_used_at = now() WHERE id = @id;

-- name: InsertRefreshToken :exec
INSERT INTO refresh_tokens (id, grant_id, tenant_id, token_hash, parent_id, expires_at, idle_expires_at)
VALUES (@id, @grant_id, @tenant_id, @token_hash, sqlc.narg(parent_id), @expires_at, @idle_expires_at);

-- name: GetRefreshToken :one
-- The token with its Grant, Client and IAM Session, read only (lookup
-- before the Client is bound).
SELECT rt.id, rt.grant_id, rt.used_at, rt.revoked_at, rt.expires_at, rt.idle_expires_at,
       g.status AS grant_status, g.expires_at AS grant_expires_at, g.scopes, g.account_id, g.session_id, g.tenant_id,
       c.client_id AS client_public_id, c.enabled AS client_enabled,
       s.auth_time, s.amr, s.acr, s.status AS session_status, s.token_hash AS session_token_hash
FROM refresh_tokens rt
JOIN grants g ON g.id = rt.grant_id
JOIN clients c ON c.id = g.client_id
JOIN iam_sessions s ON s.id = g.session_id
WHERE rt.token_hash = @token_hash;

-- name: GetRefreshTokenForUpdate :one
-- The same, locked for rotation.
SELECT rt.id, rt.grant_id, rt.used_at, rt.revoked_at, rt.expires_at, rt.idle_expires_at,
       g.status AS grant_status, g.expires_at AS grant_expires_at, g.scopes, g.account_id, g.session_id, g.tenant_id,
       c.client_id AS client_public_id, c.enabled AS client_enabled,
       s.auth_time, s.amr, s.acr, s.status AS session_status, s.token_hash AS session_token_hash
FROM refresh_tokens rt
JOIN grants g ON g.id = rt.grant_id
JOIN clients c ON c.id = g.client_id
JOIN iam_sessions s ON s.id = g.session_id
WHERE rt.token_hash = @token_hash
FOR UPDATE OF rt;

-- name: MarkRefreshTokenUsed :exec
UPDATE refresh_tokens SET used_at = now() WHERE id = @id;

-- name: RevokeGrant :exec
UPDATE grants SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE id = @id AND status = 'active';

-- name: RevokeGrantRefreshTokens :execrows
UPDATE refresh_tokens SET revoked_at = now()
WHERE grant_id = @grant_id AND revoked_at IS NULL;

-- name: RevokeSession :exec
-- Ends an IAM Session (here: refresh token reuse, docs/04 F5).
UPDATE iam_sessions SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE id = @id AND status = 'active';

-- name: RevokeSessionGrants :many
-- Every active Grant of the IAM Sessions, in all their Tenants (account
-- scope, limited to this Account).
UPDATE grants SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE session_id = ANY(@session_ids::uuid[]) AND account_id = @account_id AND status = 'active'
RETURNING id, tenant_id, client_id;

-- name: RevokeSessionRefreshTokens :execrows
UPDATE refresh_tokens rt SET revoked_at = now()
FROM grants g
WHERE g.id = rt.grant_id AND g.session_id = ANY(@session_ids::uuid[]) AND g.account_id = @account_id
  AND rt.revoked_at IS NULL;

-- name: RevokeTenantClientGrants :many
-- Every active Grant of a Client in one Tenant (tenant scope), with their
-- refresh tokens below.
UPDATE grants SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE tenant_id = @tenant_id AND client_id = @client_id AND status = 'active'
RETURNING id, account_id;

-- name: RevokeGrantsRefreshTokens :execrows
UPDATE refresh_tokens SET revoked_at = now()
WHERE grant_id = ANY(@grant_ids::uuid[]) AND revoked_at IS NULL;
