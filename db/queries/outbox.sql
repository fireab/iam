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

-- name: ReplayOutboxEvent :execrows
-- Puts a dead-lettered event back in the queue (03 §9: "can be replayed").
UPDATE outbox_events
SET dead_at = NULL, attempts = 0, last_error = NULL, next_attempt_at = now(), created_at = now()
WHERE id = @id AND dead_at IS NOT NULL;

-- name: CountDeadOutbox :one
SELECT count(*) AS dead FROM outbox_events WHERE dead_at IS NOT NULL;

-- name: OutboxLagSeconds :one
-- Age of the oldest undelivered event, 0 when none (iam_outbox_lag_seconds).
SELECT coalesce(extract(epoch FROM now() - min(created_at)), 0)::float8 AS lag_seconds
FROM outbox_events
WHERE processed_at IS NULL AND dead_at IS NULL;

-- name: PurgeProcessedOutbox :execrows
-- Retention (docs/05 §5): processed events after the first age, dead-lettered
-- events after the second. One a webhook delivery refers to stays with it: a
-- replay needs the payload.
DELETE FROM outbox_events o
WHERE (o.processed_at <= @processed_before::timestamptz OR o.dead_at <= @dead_before::timestamptz)
  AND NOT EXISTS (SELECT 1 FROM webhook_deliveries d WHERE d.event_id = o.id);

-- name: JobLastRun :one
SELECT last_run_at FROM worker_job_runs WHERE name = @name;

-- name: RecordJobRun :exec
INSERT INTO worker_job_runs (name, last_run_at) VALUES (@name, now())
ON CONFLICT (name) DO UPDATE SET last_run_at = excluded.last_run_at;

-- name: TryAdvisoryXactLock :one
-- Non-blocking advisory lock for the rest of the transaction (keys: db/locks.go).
SELECT pg_try_advisory_xact_lock(@namespace::int, @key::int) AS locked;

-- name: EnsureAuditPartitions :exec
SELECT audit_ensure_partitions(@months_ahead::int);

-- name: DeleteNoticesOf :exec
-- Whatever state they are in: the Account is gone.
DELETE FROM outbox_events WHERE type = 'account.security_notice' AND payload->>'account_id' = @account_id::text;
