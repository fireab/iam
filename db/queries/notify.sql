-- name: ReserveSMS :one
-- Counts one SMS against the Tenant's budget for the UTC day, atomically.
-- No row comes back once the budget is spent. The first of a day is always
-- counted: the caller refuses a budget of 0 itself.
INSERT INTO sms_usage (tenant_id, day, sent) VALUES (@tenant_id, (now() AT TIME ZONE 'utc')::date, 1)
ON CONFLICT (tenant_id, day) DO UPDATE SET sent = sms_usage.sent + 1
WHERE sms_usage.sent < sqlc.arg(budget)::int
RETURNING sent;

-- name: GetNotificationTemplate :one
SELECT subject, body FROM notification_templates
WHERE tenant_id = @tenant_id AND kind = @kind AND channel = @channel AND locale = @locale;

-- name: GetStoredTemplate :one
SELECT subject, body, version, updated_at FROM notification_templates
WHERE tenant_id = @tenant_id AND kind = @kind AND channel = @channel AND locale = @locale;

-- name: SaveTemplate :one
-- No row when the text is no longer at the version the change is based on
-- (0: the Tenant had none of its own).
INSERT INTO notification_templates AS nt (id, tenant_id, kind, channel, locale, subject, body)
VALUES (@id, @tenant_id, @kind, @channel, @locale, sqlc.narg(subject), @body)
ON CONFLICT ON CONSTRAINT notification_templates_unique DO UPDATE
SET subject = EXCLUDED.subject, body = EXCLUDED.body, version = nt.version + 1, updated_at = now()
WHERE nt.version = @based_on::bigint
RETURNING version, updated_at;
