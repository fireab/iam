-- name: UpsertGrant :one
-- One Grant per (IAM Session, Client, Tenant): a new code exchange of the
-- same session for the same Client renews it, also after the Client itself
-- revoked it (RFC 7009), a session limit ended it (F11) or the Account
-- withdrew its Consent: the user signed in to that Client again, and the
-- limit and the Consent were checked for this new Grant.
-- A Grant revoked in its Tenant (an admin, the Membership suspended or
-- removed, the Client disabled, the Tenant suspended: F10) is renewed only once the session has
-- authenticated again since (Step-up rule 1 asks for it). Grants revoked
-- for any other reason (logout, refresh token reuse) are never revived (no
-- row comes back). The caller also checks the session is still active.
-- Renewing a revoked Grant stamps renewed_at: access tokens issued before
-- it stay cut off (introspection).
INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
VALUES (@id, @session_id, @account_id, @client_id, @tenant_id, @scopes, @expires_at)
ON CONFLICT (session_id, client_id, tenant_id) DO UPDATE
SET scopes = EXCLUDED.scopes, expires_at = EXCLUDED.expires_at, last_used_at = now(),
    renewed_at = CASE WHEN grants.status = 'active' THEN grants.renewed_at ELSE sqlc.arg(renewed_at)::timestamptz END,
    status = 'active', revoked_at = NULL, revoked_reason = NULL
WHERE grants.status = 'active' OR grants.revoked_reason IN ('revoked_by_client', 'session_limit', 'consent_withdrawn')
   OR (grants.revoked_reason IN ('revoked_by_admin', 'membership_suspended', 'membership_removed', 'client_disabled', 'tenant_suspended')
       AND (SELECT auth_time FROM iam_sessions s WHERE s.id = grants.session_id) > grants.revoked_at)
RETURNING *;

-- name: GrantIsLive :one
-- Whether an access token's Grant still stands (introspection and
-- userinfo, account scope): Grant active, IAM Session not revoked, and the token issued
-- since the Grant was last renewed after a revocation (iat has whole
-- seconds). No row: there is no such Grant.
SELECT (g.status = 'active' AND s.status <> 'revoked'
        AND (g.renewed_at IS NULL OR sqlc.arg(issued_at)::timestamptz >= date_trunc('second', g.renewed_at)))::boolean AS live
FROM grants g
JOIN iam_sessions s ON s.id = g.session_id
WHERE g.session_id = @session_id AND g.client_id = @client_id AND g.tenant_id = @tenant_id AND g.account_id = @account_id;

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

-- name: LockRefreshTokenGrant :exec
-- Before GetRefreshTokenForUpdate: a revocation locks the Grant before its
-- refresh tokens, and the other order could deadlock with it.
SELECT g.id FROM grants g
WHERE g.id = (SELECT rt.grant_id FROM refresh_tokens rt WHERE rt.token_hash = @token_hash)
FOR NO KEY UPDATE;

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
RETURNING id, tenant_id, client_id, session_id;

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
RETURNING id, account_id, session_id;

-- name: RevokeGrantsRefreshTokens :execrows
UPDATE refresh_tokens SET revoked_at = now()
WHERE grant_id = ANY(@grant_ids::uuid[]) AND revoked_at IS NULL;

-- name: LockSessionLimit :exec
-- Serialises Grant creation for one Account in one Tenant (F11), so two
-- devices signing in at once cannot both pass the session limit.
SELECT pg_advisory_xact_lock(hashtextextended(@lock_key::text, 0));

-- name: ListSessionsInScope :many
-- The Account's active IAM Sessions holding an active Grant in a session
-- limit's scope (F11): the Tenant, or one Client in it when the Client
-- Policy sets its own limit. Oldest first.
SELECT s.id, s.created_at, s.last_seen_at, s.device_label, s.user_agent, s.ip
FROM iam_sessions s
WHERE s.account_id = @account_id AND s.status = 'active'
  AND s.idle_expires_at > now() AND s.expires_at > now()
  AND EXISTS (
    SELECT 1 FROM grants g
    WHERE g.session_id = s.id AND g.account_id = s.account_id AND g.tenant_id = @tenant_id
      AND g.status = 'active' AND g.expires_at > now()
      AND (NOT @per_client::boolean OR g.client_id = @client_id))
ORDER BY s.created_at, s.id;

-- name: RevokeSessionGrantsInScope :many
-- Revokes the Grants some of the Account's IAM Sessions hold in a session
-- limit's scope (F11); their Grants elsewhere stay.
UPDATE grants SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE session_id = ANY(@session_ids::uuid[]) AND account_id = @account_id AND tenant_id = @tenant_id
  AND status = 'active' AND (NOT @per_client::boolean OR client_id = @client_id)
RETURNING id, session_id, client_id;

-- name: RevokeAccountGrantsInTenant :many
-- Every active Grant of an Account in one Tenant (tenant scope), whatever
-- its IAM Session (F10): the sessions and other Tenants' Grants stay.
UPDATE grants g SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
FROM clients c
WHERE c.id = g.client_id AND g.tenant_id = @tenant_id AND g.account_id = @account_id AND g.status = 'active'
RETURNING g.id, g.session_id, g.client_id, c.client_id AS client_ref;

-- name: RevokeAccountClientGrants :many
-- Every active Grant of an Account for one Client in one Tenant (tenant
-- scope), whatever its IAM Session: its Consent was withdrawn.
UPDATE grants SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE tenant_id = @tenant_id AND account_id = @account_id AND client_id = @client_id AND status = 'active'
RETURNING id, session_id;

-- name: GetTenantRevocation :one
-- The latest time any of the session's Grants in the Tenant, for any
-- Client, was revoked in that Tenant (F10; null if none): entering the
-- Tenant again, with any Client, needs a fresh authentication. Same
-- reasons as the UpsertGrant renewal above.
SELECT max(revoked_at)::timestamptz AS revoked_at FROM grants
WHERE session_id = @session_id AND tenant_id = @tenant_id AND status = 'revoked'
  AND revoked_reason IN ('revoked_by_admin', 'membership_suspended', 'membership_removed', 'client_disabled', 'tenant_suspended');

-- name: RevokedInTenantSinceAuth :one
-- Whether any of the session's Grants in the Tenant was revoked there (see
-- GetTenantRevocation) since it last authenticated.
SELECT EXISTS (
  SELECT 1 FROM grants g
  JOIN iam_sessions s ON s.id = g.session_id
  WHERE g.session_id = @session_id AND g.tenant_id = @tenant_id AND g.status = 'revoked'
    AND g.revoked_reason IN ('revoked_by_admin', 'membership_suspended', 'membership_removed', 'client_disabled', 'tenant_suspended')
    AND g.revoked_at >= s.auth_time);

-- name: ListAccountGrantsInTenant :many
-- The active Grants of an Account in one Tenant (tenant scope), oldest
-- first; keyset pagination by id.
SELECT g.id, g.client_id, c.name AS client_name, g.scopes, g.created_at, g.last_used_at, g.expires_at
FROM grants g
JOIN clients c ON c.id = g.client_id
WHERE g.tenant_id = @tenant_id AND g.account_id = @account_id AND g.status = 'active' AND g.expires_at > now()
  AND g.id > @after
ORDER BY g.id
LIMIT @page_size;

-- name: RevokeTenantGrants :many
-- Every active Grant in one Tenant: it is being suspended (F15).
UPDATE grants g SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
FROM clients c
WHERE c.id = g.client_id AND g.tenant_id = @tenant_id AND g.status = 'active'
RETURNING g.id, g.account_id, g.session_id, g.client_id, c.client_id AS client_ref;

-- name: PurgeRefreshTokens :execrows
-- Retention (docs/05 §5): used, revoked or expired before the given time.
-- Grants are locked before their tokens, and one in use is left for the next
-- run, so this never waits for a refresh or a revocation.
DELETE FROM refresh_tokens
WHERE id IN (
  SELECT rt.id FROM refresh_tokens rt JOIN grants g ON g.id = rt.grant_id
  WHERE least(rt.used_at, rt.revoked_at, rt.idle_expires_at, rt.expires_at) <= @before::timestamptz
  FOR NO KEY UPDATE OF g SKIP LOCKED);

-- name: PurgeGrants :execrows
DELETE FROM grants
WHERE id IN (
  SELECT g.id FROM grants g WHERE least(g.revoked_at, g.expires_at) <= @before::timestamptz
  FOR UPDATE SKIP LOCKED);
