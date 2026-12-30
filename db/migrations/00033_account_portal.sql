-- +goose Up
-- The ETag of GET /api/v1/me: counts the changes of the Global Profile, so
-- that a change made from an old copy is refused (docs/07 §2).
ALTER TABLE accounts ADD COLUMN version bigint NOT NULL DEFAULT 1;

-- A username cannot look like an email address or a phone number, so the one
-- sign-in field takes all three. One per Account.
ALTER TABLE account_identifiers ADD CONSTRAINT account_identifiers_username_format
  CHECK (kind <> 'username' OR value_norm ~ '^[a-z][a-z0-9._-]{2,31}$');
CREATE UNIQUE INDEX account_identifiers_one_username ON account_identifiers (account_id) WHERE kind = 'username';

-- +goose Down
DROP INDEX account_identifiers_one_username;
ALTER TABLE account_identifiers DROP CONSTRAINT account_identifiers_username_format;
ALTER TABLE accounts DROP COLUMN version;
