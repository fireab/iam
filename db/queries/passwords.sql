-- name: GetPasswordCredential :one
SELECT * FROM password_credentials WHERE account_id = @account_id;

-- name: UpsertPasswordCredential :exec
INSERT INTO password_credentials (account_id, hash, length_at_set, must_change, set_at)
VALUES (@account_id, @hash, @length_at_set, @must_change, now())
ON CONFLICT (account_id) DO UPDATE
SET hash = EXCLUDED.hash, length_at_set = EXCLUDED.length_at_set,
    must_change = EXCLUDED.must_change, set_at = now();

-- name: RehashPasswordCredential :execrows
-- Replaces the hash with one made under new parameters, only if the
-- password was not changed in between.
UPDATE password_credentials SET hash = @new_hash
WHERE account_id = @account_id AND hash = @old_hash;
