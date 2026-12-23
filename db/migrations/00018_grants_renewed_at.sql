-- +goose Up
-- When a revoked Grant is renewed by a new sign-in (UpsertGrant), its row
-- becomes active again. Access tokens issued before that were cut off by
-- the revocation and must stay so: introspection (123ru7v3cj5) answers
-- active only for tokens issued since renewed_at. NULL: never revoked and
-- renewed.
ALTER TABLE grants ADD COLUMN renewed_at timestamptz;

-- +goose Down
ALTER TABLE grants DROP COLUMN renewed_at;
