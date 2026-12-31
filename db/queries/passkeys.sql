-- name: InsertPasskey :execrows
-- No row for a credential that is registered already, by any Account.
INSERT INTO webauthn_credentials (id, account_id, credential_id, public_key, sign_count, aaguid, transports, backup_eligible, user_verified, label)
VALUES (@id, @account_id, @credential_id, @public_key, @sign_count, sqlc.narg(aaguid), @transports, @backup_eligible, @user_verified, sqlc.narg(label))
ON CONFLICT (credential_id) DO NOTHING;

-- name: ListPasskeys :many
SELECT * FROM webauthn_credentials WHERE account_id = @account_id ORDER BY created_at;

-- name: LockPasskey :one
-- By the authenticator's ID; locked, so parallel uses compare their
-- counters one after the other.
SELECT * FROM webauthn_credentials WHERE credential_id = @credential_id FOR UPDATE;

-- name: HoldPasskey :one
-- Keeps a passkey from being removed until the transaction ends.
SELECT id FROM webauthn_credentials WHERE id = @id FOR SHARE;

-- name: UsePasskey :exec
UPDATE webauthn_credentials SET sign_count = @sign_count, last_used_at = now(), user_verified = user_verified OR @user_verified::boolean WHERE id = @id;

-- name: CountSignInPasskeys :one
-- Those that can sign in without a password.
SELECT count(*) FROM webauthn_credentials WHERE account_id = @account_id AND user_verified;

-- name: CountPasskeys :one
SELECT count(*) FROM webauthn_credentials WHERE account_id = @account_id;

-- name: DeleteAllPasskeys :execrows
DELETE FROM webauthn_credentials WHERE account_id = @account_id;

-- name: DeletePasskey :execrows
DELETE FROM webauthn_credentials WHERE id = @id AND account_id = @account_id;
