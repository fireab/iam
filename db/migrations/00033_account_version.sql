-- +goose Up
-- The ETag of GET /api/v1/me: counts the changes of the Global Profile, so
-- that a change made from an old copy is refused (docs/07 §2).
ALTER TABLE accounts ADD COLUMN version bigint NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE accounts DROP COLUMN version;
