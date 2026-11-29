-- name: InsertAccount :one
INSERT INTO accounts (id, status, display_name, locale)
VALUES (@id, @status, sqlc.narg(display_name), @locale)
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

-- name: MarkIdentifierVerified :one
-- Sets verified_at once; verifying again keeps the first time.
UPDATE account_identifiers
SET verified_at = coalesce(verified_at, now())
WHERE id = @id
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
