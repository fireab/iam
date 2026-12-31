-- +goose Up
-- When the Member's sessions were last revoked in the Tenant (docs/04 F10, 123ru7v3chd).
-- The Tenant console has no Grant to revoke: a session that authenticated
-- before this time must do so again to enter it.
ALTER TABLE memberships ADD COLUMN sessions_revoked_at timestamptz;

-- +goose Down
ALTER TABLE memberships DROP COLUMN sessions_revoked_at;
