-- +goose Up
-- The version of a Membership: its ETag in the Management API (docs/07 §2,
-- 123ru7v3k7f). Every change of its status, Tenant Attributes or Roles adds
-- one, so a change based on an older version is refused.
ALTER TABLE memberships ADD COLUMN version bigint NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE memberships DROP COLUMN version;
