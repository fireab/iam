-- +goose Up
-- Password reset (123ru7v3cj6; docs/04 F12): after a reset an enrolled
-- second factor must be passed at the next sign-in, whatever the Tenant's
-- Policy asks. Cleared once a factor is passed.
ALTER TABLE password_credentials ADD COLUMN mfa_pending boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE password_credentials DROP COLUMN mfa_pending;
