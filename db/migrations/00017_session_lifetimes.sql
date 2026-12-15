-- +goose Up
-- IAM Session lifetimes from the effective Policy (123ru7v3chv, docs/06 §4
-- "Session lifetimes"). An IAM Session is shared by every Tenant the
-- Account enters in that browser, and each Tenant's Policy has its own
-- session.idle_timeout and session.absolute_lifetime. The row keeps the
-- loosest of the Policies it has served: idle_timeout_s is its sliding idle
-- window (idle_expires_at moves to now + idle_timeout_s on every use), and
-- absolute_s its absolute lifetime, counted from auth_time (a fresh sign-in,
-- including a re-authentication, starts it over); expires_at only grows.
-- Each Tenant's own, possibly tighter, limits are checked by the Step-up
-- engine when the session enters it. Ranges: the Policy bounds (docs/06 §5).
ALTER TABLE iam_sessions
  ADD COLUMN idle_timeout_s integer NOT NULL DEFAULT 1800,
  ADD COLUMN absolute_s     integer NOT NULL DEFAULT 43200,
  ADD CONSTRAINT iam_sessions_idle_timeout_range CHECK (idle_timeout_s BETWEEN 60 AND 86400),
  ADD CONSTRAINT iam_sessions_absolute_range CHECK (absolute_s BETWEEN 300 AND 2592000);

-- The device list (GET /me/sessions, docs/07): an Account's active
-- sessions, most recently used first.
DROP INDEX iam_sessions_account_active;
CREATE INDEX iam_sessions_account_active ON iam_sessions (account_id, last_seen_at DESC) WHERE status = 'active';

-- +goose Down
DROP INDEX iam_sessions_account_active;
CREATE INDEX iam_sessions_account_active ON iam_sessions (account_id) WHERE status = 'active';
ALTER TABLE iam_sessions
  DROP CONSTRAINT iam_sessions_absolute_range, DROP CONSTRAINT iam_sessions_idle_timeout_range,
  DROP COLUMN absolute_s, DROP COLUMN idle_timeout_s;
