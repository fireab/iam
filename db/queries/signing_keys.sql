-- name: InsertSigningKey :exec
INSERT INTO signing_keys (id, kid, alg, public_jwk, private_enc, master_key_version, status, activated_at)
VALUES (@id, @kid, @alg, @public_jwk, @private_enc, @master_key_version, @status, @activated_at);

-- name: GetActiveSigningKey :one
SELECT id, kid, alg, private_enc, master_key_version
FROM signing_keys
WHERE status = 'active';

-- name: ListPublishedSigningKeys :many
-- Keys whose public part belongs in JWKS: announced, signing, or retired
-- within the window in which tokens they signed can still be valid.
SELECT kid, alg, public_jwk, status
FROM signing_keys
WHERE status IN ('next', 'active')
   OR (status = 'retired' AND retired_at > now() - make_interval(secs => @retired_window_seconds::float8))
ORDER BY created_at;

-- name: ListSigningKeys :many
-- What can be told about every key, newest first. Never the private key.
SELECT kid, alg, status, activated_at, retired_at, created_at FROM signing_keys ORDER BY created_at DESC, id DESC;

-- name: PromoteNextSigningKey :one
-- Makes the oldest announced key active (used when no key is active).
UPDATE signing_keys
SET status = 'active', activated_at = now()
WHERE id = (SELECT id FROM signing_keys WHERE status = 'next' ORDER BY created_at LIMIT 1)
RETURNING kid;

-- name: AdvisoryXactLock :exec
-- Takes an advisory lock for the rest of the transaction (keys: db/locks.go).
SELECT pg_advisory_xact_lock(@namespace::int, @key::int);

-- name: GetNextSigningKey :one
-- The announced key that PromoteNextSigningKey takes.
SELECT kid, created_at FROM signing_keys WHERE status = 'next' ORDER BY created_at LIMIT 1;

-- name: RetireActiveSigningKey :one
UPDATE signing_keys SET status = 'retired', retired_at = now() WHERE status = 'active' RETURNING kid;
