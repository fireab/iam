-- +goose Up
-- IAM Session lifetimes from the effective Policy (123ru7v3chv, docs/06 §4
-- "Session lifetimes"). An IAM Session is shared by every Tenant the
-- Account enters in that browser, and each Tenant's Policy has its own
-- session.idle_timeout and session.absolute_lifetime. The row keeps the
-- loosest of the Policies it has served: idle_timeout_s is its sliding idle
-- window (idle_expires_at moves to now + idle_timeout_s on every use), and
-- expires_at only grows. Each Tenant's own, possibly tighter, limits are
-- checked by the Step-up engine when the session enters it.
ALTER TABLE iam_sessions
  ADD COLUMN idle_timeout_s integer NOT NULL DEFAULT 1800,
  ADD CONSTRAINT iam_sessions_idle_timeout_range CHECK (idle_timeout_s BETWEEN 60 AND 86400);

-- The device list (GET /me/sessions, docs/07): an Account's active
-- sessions, most recently used first.
DROP INDEX iam_sessions_account_active;
CREATE INDEX iam_sessions_account_active ON iam_sessions (account_id, last_seen_at DESC) WHERE status = 'active';

-- +goose Down
DROP INDEX iam_sessions_account_active;
CREATE INDEX iam_sessions_account_active ON iam_sessions (account_id) WHERE status = 'active';
ALTER TABLE iam_sessions DROP CONSTRAINT iam_sessions_idle_timeout_range, DROP COLUMN idle_timeout_s;
