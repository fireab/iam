-- name: InsertSession :one
INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, user_agent, ip, device_label,
                          idle_timeout_s, absolute_s, idle_expires_at, expires_at, login_kind, platform_reason)
VALUES (@id, @token_hash, @account_id, @auth_time, @amr, @acr, sqlc.narg(user_agent), sqlc.narg(ip), sqlc.narg(device_label),
        @idle_timeout_s, @absolute_s, @idle_expires_at, @expires_at, @login_kind, sqlc.narg(platform_reason))
RETURNING *;

-- name: GetActiveSessionByTokenHash :one
-- Not one of the Platform console.
SELECT * FROM iam_sessions
WHERE token_hash = @token_hash AND status = 'active' AND platform_reason IS NULL
  AND idle_expires_at > now() AND expires_at > now();

-- name: UsePlatformSession :one
-- An active session of the Platform console. A use: its idle window starts
-- over.
UPDATE iam_sessions
SET last_seen_at    = now(),
    idle_expires_at = least(now() + make_interval(secs => idle_timeout_s), expires_at)
WHERE token_hash = @token_hash AND status = 'active' AND platform_reason IS NOT NULL
  AND idle_expires_at > now() AND expires_at > now()
RETURNING *;

-- name: GetSessionStatus :one
SELECT status FROM iam_sessions WHERE id = @id;

-- name: EndSessions :many
-- Ends an Account's active IAM Sessions (logout); returns their IDs and
-- token hashes so the cache entries can be deleted.
UPDATE iam_sessions SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE id = ANY(@ids::uuid[]) AND account_id = @account_id AND status = 'active'
RETURNING id, token_hash;

-- name: LockActiveSessionOfAccount :one
-- The active session of a token, locked so concurrent factor updates
-- apply one after the other, each on the other's amr.
SELECT * FROM iam_sessions
WHERE token_hash = @token_hash AND account_id = @account_id AND status = 'active'
  AND idle_expires_at > now() AND expires_at > now()
FOR UPDATE;

-- name: SetSessionFactors :one
-- Records the session's factors (Step-up, docs/06 section 4). auth_time is the
-- primary authentication's and stays. A use: the idle window starts over.
UPDATE iam_sessions
SET idle_expires_at = least(now() + make_interval(secs => idle_timeout_s), expires_at),
    last_seen_at    = now(),
    amr             = @amr,
    acr             = @acr
WHERE id = @id
RETURNING *;

-- name: GetActiveSession :one
SELECT * FROM iam_sessions
WHERE id = @id AND status = 'active' AND idle_expires_at > now() AND expires_at > now();

-- name: ReauthenticateSession :one
-- A fresh primary authentication (Step-up rule 1): auth_time moves on, and
-- with it the absolute end (counted from auth_time); the idle window starts
-- over. The factors stay: the session's other Grants keep the level they
-- reached. A session of the Platform console keeps its absolute end.
UPDATE iam_sessions
SET auth_time       = @auth_time,
    last_seen_at    = now(),
    expires_at      = CASE WHEN platform_reason IS NULL THEN greatest(expires_at, sqlc.arg(auth_time)::timestamptz + make_interval(secs => absolute_s)) ELSE expires_at END,
    idle_expires_at = least(now() + make_interval(secs => idle_timeout_s),
                            CASE WHEN platform_reason IS NULL THEN greatest(expires_at, sqlc.arg(auth_time)::timestamptz + make_interval(secs => absolute_s)) ELSE expires_at END)
WHERE token_hash = @token_hash AND account_id = @account_id AND status = 'active'
  AND idle_expires_at > now() AND expires_at > now()
RETURNING *;

-- name: TouchSession :one
-- The session entered a Tenant (the Step-up passed): it was used now, so
-- its idle window starts over. The window and the absolute end grow to the
-- Tenant's Policy if it is looser than what the row has, and never shrink:
-- the session may still serve a looser Tenant (docs/06 section 4 "Session lifetimes").
UPDATE iam_sessions
SET last_seen_at    = now(),
    idle_timeout_s  = greatest(idle_timeout_s, @idle_timeout_s::integer),
    absolute_s      = greatest(absolute_s, @absolute_s::integer),
    idle_expires_at = least(
        now() + make_interval(secs => greatest(idle_timeout_s, @idle_timeout_s::integer)),
        greatest(expires_at, auth_time + make_interval(secs => greatest(absolute_s, @absolute_s::integer)))),
    expires_at      = greatest(expires_at, auth_time + make_interval(secs => greatest(absolute_s, @absolute_s::integer)))
WHERE id = @id AND status = 'active' AND idle_expires_at > now() AND expires_at > now()
RETURNING *;

-- name: ListAccountSessions :many
-- The device list (GET /me/sessions, docs/07): the Account's active
-- sessions, most recently used first.
SELECT * FROM iam_sessions
WHERE account_id = @account_id AND status = 'active'
  AND idle_expires_at > now() AND expires_at > now()
ORDER BY last_seen_at DESC, id;

-- name: EndAccountSessions :many
-- Ends every active IAM Session of an Account except keep (uuid.Nil keeps
-- none): password change, MFA reset, Account disabled (F10).
UPDATE iam_sessions SET status = 'revoked', revoked_at = now(), revoked_reason = @reason
WHERE account_id = @account_id AND status = 'active' AND id <> @keep
RETURNING id, token_hash;

-- name: GetSessionAccount :one
SELECT account_id FROM iam_sessions WHERE id = @id;

-- name: AddVerifiedIdentifier :one
-- An Identifier was proved with a code during the session (Step-up rules 4
-- and 5). A use: the idle window starts over.
UPDATE iam_sessions
SET verified_identifiers = array_append(array_remove(verified_identifiers, sqlc.arg(identifier_id)::uuid), sqlc.arg(identifier_id)::uuid),
    last_seen_at         = now(),
    idle_expires_at      = least(now() + make_interval(secs => idle_timeout_s), expires_at)
WHERE token_hash = @token_hash AND account_id = @account_id AND status = 'active'
  AND idle_expires_at > now() AND expires_at > now()
RETURNING *;

-- name: PurgeSessions :execrows
-- Retention (docs/05 §5): over before the given time. One that still has a
-- Grant stays with it (a refresh token can outlive its session).
DELETE FROM iam_sessions
WHERE id IN (
  SELECT s.id FROM iam_sessions s
  WHERE least(s.revoked_at, s.idle_expires_at, s.expires_at) <= @before::timestamptz
    AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.session_id = s.id)
  FOR UPDATE SKIP LOCKED);

-- name: ListTenantsWithGrants :many
SELECT DISTINCT tenant_id FROM grants WHERE client_id = @client_id AND status = 'active' ORDER BY tenant_id;
