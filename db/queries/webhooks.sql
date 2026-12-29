-- name: LockWebhookEndpoints :exec
-- Serialises registrations in one Tenant, so that they can be counted.
SELECT pg_advisory_xact_lock(hashtextextended(@lock_key::text, 0));

-- name: CountWebhookEndpoints :one
SELECT count(*) FROM webhook_endpoints WHERE tenant_id = @tenant_id;

-- name: InsertWebhookEndpoint :one
INSERT INTO webhook_endpoints (id, tenant_id, url, event_types, secret_enc, key_version, enabled)
VALUES (@id, @tenant_id, @url, @event_types, @secret_enc, @key_version, @enabled)
RETURNING *;

-- name: ListWebhookEndpoints :many
SELECT * FROM webhook_endpoints WHERE tenant_id = @tenant_id AND id > @after ORDER BY id LIMIT @page_size;

-- name: GetWebhookEndpoint :one
SELECT * FROM webhook_endpoints WHERE id = @id AND tenant_id = @tenant_id;

-- name: LockWebhookEndpoint :one
SELECT * FROM webhook_endpoints WHERE id = @id AND tenant_id = @tenant_id FOR UPDATE;

-- name: UpdateWebhookEndpoint :one
UPDATE webhook_endpoints SET url = @url, event_types = @event_types, enabled = @enabled, version = version + 1
WHERE id = @id AND tenant_id = @tenant_id
RETURNING *;

-- name: DeleteWebhookEndpoint :exec
DELETE FROM webhook_endpoints WHERE id = @id AND tenant_id = @tenant_id;

-- name: DeleteEndpointDeliveries :execrows
DELETE FROM webhook_deliveries WHERE endpoint_id = @endpoint_id AND tenant_id = @tenant_id;

-- name: ListSubscribedEndpoints :many
SELECT id FROM webhook_endpoints
WHERE tenant_id = @tenant_id AND enabled AND @event_type::text = ANY(event_types)
ORDER BY id;

-- name: InsertWebhookDelivery :exec
-- An event handed out twice still gives one delivery per endpoint.
INSERT INTO webhook_deliveries (id, endpoint_id, tenant_id, event_id) VALUES (@id, @endpoint_id, @tenant_id, @event_id)
ON CONFLICT ON CONSTRAINT webhook_deliveries_once DO NOTHING;

-- name: ListWebhookDeliveries :many
SELECT sqlc.embed(d), o.type AS event_type
FROM webhook_deliveries d JOIN outbox_events o ON o.id = d.event_id
WHERE d.endpoint_id = @endpoint_id AND d.tenant_id = @tenant_id
  AND (sqlc.narg(before)::uuid IS NULL OR d.id < sqlc.narg(before))
  AND (sqlc.narg(status)::text IS NULL OR d.status = sqlc.narg(status))
ORDER BY d.id DESC
LIMIT @page_size;

-- name: GetWebhookDelivery :one
SELECT sqlc.embed(d), o.type AS event_type
FROM webhook_deliveries d JOIN outbox_events o ON o.id = d.event_id
WHERE d.id = @id AND d.tenant_id = @tenant_id;

-- name: LockWebhookDelivery :one
SELECT endpoint_id, status FROM webhook_deliveries WHERE id = @id AND tenant_id = @tenant_id FOR UPDATE;

-- name: RequeueWebhookDelivery :exec
UPDATE webhook_deliveries SET status = 'pending', attempt = 0, next_attempt_at = now(), queued_at = now()
WHERE id = @id AND tenant_id = @tenant_id;

-- name: ClaimWebhookDeliveries :many
-- Due deliveries, taken for one attempt: until the lease ends no other
-- worker takes them, and if this one dies they are due again. A Tenant and
-- an endpoint get a share of each batch only, so one that is slow or has a
-- long queue does not hold up the others.
WITH ranked AS (
  SELECT id, row_number() OVER (PARTITION BY tenant_id ORDER BY next_attempt_at, id) AS in_tenant,
         row_number() OVER (PARTITION BY endpoint_id ORDER BY next_attempt_at, id) AS in_endpoint
  FROM webhook_deliveries WHERE status = 'pending' AND next_attempt_at <= now()
), due AS (
  SELECT d.id FROM webhook_deliveries d JOIN ranked r ON r.id = d.id
  WHERE r.in_tenant <= @per_tenant::int AND r.in_endpoint <= @per_endpoint::int
    AND d.status = 'pending' AND d.next_attempt_at <= now()
  ORDER BY d.next_attempt_at, d.id
  LIMIT @batch_size
  FOR UPDATE OF d SKIP LOCKED
)
UPDATE webhook_deliveries SET attempt = attempt + 1, next_attempt_at = now() + make_interval(secs => @lease_seconds::float8)
FROM due WHERE webhook_deliveries.id = due.id
RETURNING webhook_deliveries.id;

-- name: ListClaimedDeliveries :many
-- What to send. No row for a delivery whose endpoint is gone.
SELECT d.id, d.tenant_id, d.endpoint_id, d.attempt, d.queued_at, e.url, e.enabled, e.secret_enc, e.key_version,
       o.id AS event_id, o.type AS event_type, o.payload, o.created_at AS occurred_at
FROM webhook_deliveries d
JOIN webhook_endpoints e ON e.id = d.endpoint_id AND e.tenant_id = d.tenant_id
JOIN outbox_events o ON o.id = d.event_id AND o.tenant_id = d.tenant_id
WHERE d.id = ANY(@ids::uuid[]);

-- name: DropWebhookDeliveries :exec
DELETE FROM webhook_deliveries WHERE id = ANY(@ids::uuid[]);

-- name: RecordWebhookAttempt :execrows
-- Only the attempt that was claimed: a late answer changes nothing.
UPDATE webhook_deliveries
SET status = @status, last_status_code = sqlc.narg(last_status_code), last_error = sqlc.narg(last_error),
    next_attempt_at = CASE WHEN @status = 'pending' THEN now() + make_interval(secs => @retry_after_seconds::float8) END
WHERE id = @id AND attempt = @attempt AND status = 'pending';

-- name: PurgeWebhookDeliveries :execrows
DELETE FROM webhook_deliveries
WHERE status <> 'pending' AND created_at < now() - make_interval(secs => @older_than_seconds::float8);
