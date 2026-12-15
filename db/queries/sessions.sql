-- name: InsertSession :one
INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, user_agent, ip, device_label,
                          idle_timeout_s, idle_expires_at, expires_at)
VALUES (@id, @token_hash, @account_id, @auth_time, @amr, @acr, sqlc.narg(user_agent), sqlc.narg(ip), sqlc.narg(device_label),
        @idle_timeout_s, @idle_expires_at, @expires_at)
RETURNING *;

-- name: GetActiveSessionByTokenHash :one
SELECT * FROM iam_sessions
WHERE token_hash = @token_hash AND status = 'active'
  AND idle_expires_at > now() AND expires_at > now();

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
-- Records the session's factors (Step-up, docs/06 §4). auth_time is the
-- primary authentication's and stays.
UPDATE iam_sessions SET amr = @amr, acr = @acr, last_seen_at = now()
WHERE id = @id
RETURNING *;

-- name: GetActiveSession :one
SELECT * FROM iam_sessions
WHERE id = @id AND status = 'active' AND idle_expires_at > now() AND expires_at > now();

-- name: ReauthenticateSession :one
-- A fresh primary authentication (Step-up rule 1): auth_time moves on. The
-- factors stay: the session's other Grants keep the level they reached.
UPDATE iam_sessions SET auth_time = @auth_time, last_seen_at = now()
WHERE token_hash = @token_hash AND account_id = @account_id AND status = 'active'
  AND idle_expires_at > now() AND expires_at > now()
RETURNING *;

-- name: TouchSession :one
-- The session entered a Tenant (the Step-up passed): it was used now, so
-- its idle window starts over. The window and the absolute end grow to the
-- Tenant's Policy if it is looser than what the row has, and never shrink:
-- the session may still serve a looser Tenant (docs/06 §4 "Session lifetimes").
UPDATE iam_sessions
SET last_seen_at    = now(),
    idle_timeout_s  = greatest(idle_timeout_s, @idle_timeout_s::integer),
    idle_expires_at = least(
        now() + make_interval(secs => greatest(idle_timeout_s, @idle_timeout_s::integer)),
        greatest(expires_at, created_at + make_interval(secs => @absolute_s::integer))),
    expires_at      = greatest(expires_at, created_at + make_interval(secs => @absolute_s::integer))
WHERE id = @id AND status = 'active' AND idle_expires_at > now() AND expires_at > now()
RETURNING *;

-- name: ListAccountSessions :many
-- The device list (GET /me/sessions, docs/07): the Account's active
-- sessions, most recently used first.
SELECT * FROM iam_sessions
WHERE account_id = @account_id AND status = 'active'
  AND idle_expires_at > now() AND expires_at > now()
ORDER BY last_seen_at DESC, id;
