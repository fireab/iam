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
