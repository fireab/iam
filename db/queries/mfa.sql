-- name: DeletePendingTOTP :exec
-- An Account has at most one unconfirmed enrollment: starting a new one
-- (or confirming) drops the others.
DELETE FROM totp_credentials WHERE account_id = @account_id AND confirmed_at IS NULL;

-- name: InsertTOTP :exec
INSERT INTO totp_credentials (id, account_id, secret_enc, key_version, label)
VALUES (@id, @account_id, @secret_enc, @key_version, sqlc.narg(label));

-- name: GetPendingTOTP :one
SELECT * FROM totp_credentials
WHERE id = @id AND account_id = @account_id AND confirmed_at IS NULL
  AND created_at > now() - interval '15 minutes'
FOR UPDATE;

-- name: ConfirmTOTP :exec
UPDATE totp_credentials SET confirmed_at = now(), last_used_step = @step WHERE id = @id;

-- name: ListConfirmedTOTP :many
SELECT * FROM totp_credentials
WHERE account_id = @account_id AND confirmed_at IS NOT NULL
ORDER BY created_at;

-- name: UseTOTPStep :execrows
-- Accepts a time step once: a step at or before the last accepted one is a
-- replay (two parallel requests with the same code: only one row updates).
UPDATE totp_credentials SET last_used_step = @step
WHERE id = @id AND confirmed_at IS NOT NULL AND (last_used_step IS NULL OR last_used_step < @step);

-- name: DeleteTOTP :execrows
DELETE FROM totp_credentials WHERE id = @id AND account_id = @account_id AND confirmed_at IS NOT NULL;

-- name: CountConfirmedTOTP :one
SELECT count(*) FROM totp_credentials WHERE account_id = @account_id AND confirmed_at IS NOT NULL;

-- name: DeleteRecoveryCodes :exec
DELETE FROM recovery_codes WHERE account_id = @account_id;

-- name: InsertRecoveryCode :exec
INSERT INTO recovery_codes (id, account_id, code_hash, key_version) VALUES (@id, @account_id, @code_hash, @key_version);

-- name: ListUnusedRecoveryCodes :many
-- At most 10 rows: each is compared under its own key version.
SELECT id, code_hash, key_version FROM recovery_codes
WHERE account_id = @account_id AND used_at IS NULL
FOR UPDATE;

-- name: MarkRecoveryCodeUsed :execrows
UPDATE recovery_codes SET used_at = now() WHERE id = @id AND used_at IS NULL;

-- name: CountUnusedRecoveryCodes :one
SELECT count(*) FROM recovery_codes WHERE account_id = @account_id AND used_at IS NULL;

-- name: DeleteAllTOTP :execrows
-- Every TOTP credential of an Account, confirmed or not (MFA reset, F12).
DELETE FROM totp_credentials WHERE account_id = @account_id;
