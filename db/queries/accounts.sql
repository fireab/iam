-- name: InsertAccount :one
INSERT INTO accounts (id, status, display_name, given_name, family_name, picture_url, locale)
VALUES (@id, @status, sqlc.narg(display_name), sqlc.narg(given_name), sqlc.narg(family_name), sqlc.narg(picture_url), @locale)
RETURNING *;

-- name: GetAccount :one
SELECT * FROM accounts WHERE id = @id;

-- name: InsertIdentifier :one
INSERT INTO account_identifiers (id, account_id, kind, value_norm, is_primary)
VALUES (@id, @account_id, @kind, @value_norm, @is_primary)
RETURNING *;

-- name: GetIdentifierByValue :one
SELECT * FROM account_identifiers WHERE kind = @kind AND value_norm = @value_norm;

-- name: ListAccountIdentifiers :many
SELECT * FROM account_identifiers WHERE account_id = @account_id ORDER BY kind, created_at;

-- name: GetIdentifier :one
SELECT * FROM account_identifiers WHERE id = @id;

-- name: MarkIdentifierVerified :one
-- Sets verified_at once. No row comes back if it was already verified (or
-- does not exist), so exactly one caller records the verification.
UPDATE account_identifiers
SET verified_at = now()
WHERE id = @id AND verified_at IS NULL
RETURNING *;

-- name: ClearPrimaryIdentifier :exec
UPDATE account_identifiers
SET is_primary = false
WHERE account_id = @account_id AND kind = @kind AND is_primary;

-- name: SetPrimaryIdentifier :execrows
-- Only a verified Identifier can become primary.
UPDATE account_identifiers
SET is_primary = true
WHERE id = @id AND account_id = @account_id AND verified_at IS NOT NULL;

-- name: DisableAccount :one
-- No row when the Account does not exist or is already disabled.
UPDATE accounts SET status = 'disabled', disabled_reason = @reason, updated_at = now()
WHERE id = @id AND status <> 'disabled'
RETURNING *;

-- name: HoldAccountStatus :one
-- The status stays as it is until the transaction ends. Lock order: the
-- Account, then its Credentials, then its IAM Sessions.
SELECT status FROM accounts WHERE id = @id FOR SHARE;

-- name: LockAccountStatus :one
-- As HoldAccountStatus, one transaction at a time.
SELECT status FROM accounts WHERE id = @id FOR NO KEY UPDATE;

-- name: ActivateAccount :execrows
-- No row when the Account is not pending.
UPDATE accounts SET status = 'active', updated_at = now() WHERE id = @id AND status = 'pending';

-- name: UpdateProfile :one
-- No row when the Account does not exist or has another version.
UPDATE accounts
SET display_name = sqlc.narg(display_name), given_name = sqlc.narg(given_name), family_name = sqlc.narg(family_name),
    picture_url = sqlc.narg(picture_url), locale = @locale, version = version + 1, updated_at = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: InsertUsername :one
-- There is nothing to verify about a username: it is usable at once.
INSERT INTO account_identifiers (id, account_id, kind, value_norm, is_primary, verified_at)
VALUES (@id, @account_id, 'username', @value_norm, true, now())
RETURNING *;

-- name: DeleteIdentifier :execrows
DELETE FROM account_identifiers WHERE id = @id AND account_id = @account_id;

-- name: RequestAccountDeletion :one
-- No row when the Account is not active.
UPDATE accounts SET status = 'pending_deletion', deletion_requested_at = now(), updated_at = now()
WHERE id = @id AND status = 'active'
RETURNING *;

-- name: CancelAccountDeletion :execrows
-- No row when it is not being deleted, or was asked for before since.
UPDATE accounts SET status = 'active', deletion_requested_at = NULL, updated_at = now()
WHERE id = @id AND status = 'pending_deletion' AND deletion_requested_at > @since;
