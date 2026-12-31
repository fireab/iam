-- +goose Up
-- When the Member was last signed out of the Tenant (docs/04 F10, 123ru7v3chd).
-- The Tenant console has no Grant to revoke: a session that authenticated
-- before this time must do so again to enter it.
ALTER TABLE memberships ADD COLUMN signed_out_at timestamptz;

-- +goose Down
ALTER TABLE memberships DROP COLUMN signed_out_at;
