-- name: GetPasswordCredential :one
SELECT * FROM password_credentials WHERE account_id = @account_id;

-- name: UpsertPasswordCredential :exec
-- mfa_pending, once set by a reset, stays until ClearMFAPending.
INSERT INTO password_credentials (account_id, hash, length_at_set, must_change, mfa_pending, set_at)
VALUES (@account_id, @hash, @length_at_set, @must_change, @mfa_pending, now())
ON CONFLICT (account_id) DO UPDATE
SET hash = EXCLUDED.hash, length_at_set = EXCLUDED.length_at_set,
    must_change = EXCLUDED.must_change, set_at = now(),
    mfa_pending = password_credentials.mfa_pending OR EXCLUDED.mfa_pending;

-- name: ClearMFAPending :exec
UPDATE password_credentials SET mfa_pending = false WHERE account_id = @account_id AND mfa_pending;

-- name: RehashPasswordCredential :execrows
-- Replaces the hash with one made under new parameters, only if the
-- password was not changed in between.
UPDATE password_credentials SET hash = @new_hash
WHERE account_id = @account_id AND hash = @old_hash;

-- name: LockPasswordSetAt :one
-- When the password was set, held until the transaction ends: a change
-- waits for it, or is seen by it.
SELECT set_at FROM password_credentials WHERE account_id = @account_id FOR UPDATE;
