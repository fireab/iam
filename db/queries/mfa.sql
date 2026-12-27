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

-- name: SetSMSFactor :exec
INSERT INTO sms_factor (account_id, identifier_id) VALUES (@account_id, @identifier_id)
ON CONFLICT (account_id) DO UPDATE SET identifier_id = EXCLUDED.identifier_id, enabled_at = now();

-- name: GetSMSFactorPhone :one
-- The verified phone an Account's SMS factor sends to.
SELECT i.* FROM sms_factor f JOIN account_identifiers i ON i.id = f.identifier_id
WHERE f.account_id = @account_id AND i.account_id = f.account_id AND i.kind = 'phone' AND i.verified_at IS NOT NULL;

-- name: DeleteSMSFactor :execrows
DELETE FROM sms_factor WHERE account_id = @account_id;

-- name: UnverifyPhones :execrows
-- MFA reset: a lost phone must not stay the only one codes go to, so the
-- Account's phones are to be confirmed again. Not when a phone is its only
-- way to sign in.
UPDATE account_identifiers i SET verified_at = NULL
WHERE i.account_id = @account_id AND i.kind = 'phone' AND i.verified_at IS NOT NULL
  AND EXISTS (SELECT 1 FROM account_identifiers o
              WHERE o.account_id = i.account_id AND o.kind = 'email' AND o.verified_at IS NOT NULL);
