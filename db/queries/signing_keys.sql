-- name: InsertSigningKey :exec
INSERT INTO signing_keys (id, kid, alg, public_jwk, private_enc, master_key_version, status, activated_at)
VALUES (@id, @kid, @alg, @public_jwk, @private_enc, @master_key_version, @status, @activated_at);

-- name: GetActiveSigningKey :one
SELECT id, kid, alg, private_enc, master_key_version
FROM signing_keys
WHERE status = 'active';

-- name: ListPublishedSigningKeys :many
-- Keys whose public part belongs in JWKS: announced, signing, or retired but
-- still verifying tokens issued before rotation.
SELECT kid, alg, public_jwk, status
FROM signing_keys
WHERE status IN ('next', 'active', 'retired')
ORDER BY created_at;

-- name: LockSigningKeys :exec
-- Serialises key creation across instances for the rest of the transaction.
SELECT pg_advisory_xact_lock(hashtext('signing_keys'));
