-- name: InsertOutboxEvent :exec
INSERT INTO outbox_events (id, tenant_id, type, payload)
VALUES (@id, @tenant_id, @type, @payload);

-- name: ClaimOutboxEvents :many
-- Due, undelivered events, locked for this transaction. SKIP LOCKED lets
-- several workers claim disjoint batches.
SELECT id, tenant_id, type, payload, attempts, created_at
FROM outbox_events
WHERE processed_at IS NULL AND dead_at IS NULL AND next_attempt_at <= now()
ORDER BY next_attempt_at, created_at
LIMIT @batch_size
FOR UPDATE SKIP LOCKED;

-- name: MarkOutboxProcessed :exec
UPDATE outbox_events SET processed_at = now(), attempts = attempts + 1, last_error = NULL
WHERE id = @id;

-- name: MarkOutboxFailed :exec
UPDATE outbox_events
SET attempts = attempts + 1,
    last_error = @last_error,
    next_attempt_at = now() + make_interval(secs => @retry_after_seconds::float8),
    dead_at = CASE WHEN @dead::boolean THEN now() END
WHERE id = @id;

-- name: OutboxLagSeconds :one
-- Age of the oldest undelivered event, 0 when none (iam_outbox_lag_seconds).
SELECT coalesce(extract(epoch FROM now() - min(created_at)), 0)::float8 AS lag_seconds
FROM outbox_events
WHERE processed_at IS NULL AND dead_at IS NULL;

-- name: PurgeProcessedOutbox :execrows
-- Retention: processed events are deleted after the given age (docs/05 §5).
DELETE FROM outbox_events
WHERE processed_at < now() - make_interval(secs => @older_than_seconds::float8);

-- name: TryAdvisoryXactLock :one
-- Non-blocking advisory lock for the rest of the transaction (keys: db/locks.go).
SELECT pg_try_advisory_xact_lock(@namespace::int, @key::int) AS locked;

-- name: EnsureAuditPartitions :exec
SELECT audit_ensure_partitions(@months_ahead::int);
