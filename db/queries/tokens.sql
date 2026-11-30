-- name: UpsertGrant :one
-- One Grant per (IAM Session, Client, Tenant): a new login of the same
-- session to the same Client refreshes it.
INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
VALUES (@id, @session_id, @account_id, @client_id, @tenant_id, @scopes, @expires_at)
ON CONFLICT (session_id, client_id, tenant_id) DO UPDATE
SET scopes = EXCLUDED.scopes, expires_at = EXCLUDED.expires_at,
    status = 'active', revoked_at = NULL, revoked_reason = NULL
RETURNING *;

-- name: InsertRefreshToken :exec
INSERT INTO refresh_tokens (id, grant_id, tenant_id, token_hash, parent_id, expires_at, idle_expires_at)
VALUES (@id, @grant_id, @tenant_id, @token_hash, sqlc.narg(parent_id), @expires_at, @idle_expires_at);

-- name: GetRefreshTokenForUpdate :one
-- The token and its Grant and IAM Session, locked for rotation.
SELECT rt.id, rt.grant_id, rt.used_at, rt.revoked_at, rt.expires_at, rt.idle_expires_at,
       g.status AS grant_status, g.scopes, g.account_id, g.session_id, g.tenant_id,
       c.client_id AS client_public_id,
       s.auth_time, s.amr, s.acr, s.status AS session_status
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
