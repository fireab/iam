-- name: InsertSession :one
INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, user_agent, ip, idle_expires_at, expires_at)
VALUES (@id, @token_hash, @account_id, @auth_time, @amr, @acr, sqlc.narg(user_agent), sqlc.narg(ip), @idle_expires_at, @expires_at)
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
