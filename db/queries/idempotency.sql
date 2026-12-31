-- name: ClaimIdempotencyKey :execrows
-- Affects a row for the one request that may run: the key is new, or expired.
INSERT INTO idempotency_keys (caller, key, request_mac, key_version, expires_at)
VALUES (@caller, @key, @request_mac, @key_version, now() + make_interval(secs => @lease_seconds::float8))
ON CONFLICT (caller, key) DO UPDATE
SET request_mac = EXCLUDED.request_mac, key_version = EXCLUDED.key_version, expires_at = EXCLUDED.expires_at,
    status_code = NULL, response_enc = NULL
WHERE idempotency_keys.expires_at < now();

-- name: GetIdempotencyKey :one
SELECT * FROM idempotency_keys WHERE caller = @caller AND key = @key;

-- name: AnswerIdempotencyKey :exec
UPDATE idempotency_keys
SET status_code = @status_code, response_enc = @response_enc, expires_at = now() + make_interval(secs => @keep_seconds::float8)
WHERE caller = @caller AND key = @key AND request_mac = @request_mac AND status_code IS NULL;

-- name: ReleaseIdempotencyKey :exec
-- After a failure on our side: a retry runs again.
DELETE FROM idempotency_keys WHERE caller = @caller AND key = @key AND request_mac = @request_mac AND status_code IS NULL;

-- name: PurgeIdempotencyKeys :execrows
DELETE FROM idempotency_keys WHERE expires_at <= @now::timestamptz;
