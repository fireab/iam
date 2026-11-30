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
