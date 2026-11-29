-- +goose Up
-- Accounts and Identifiers (docs/05-data-model.md §2.1, ADR 0002). Global:
-- an Account is one person across all Tenants, so these tables have no
-- tenant_id and no RLS. Credentials arrive in later migrations.

CREATE TYPE account_status AS ENUM ('pending', 'active', 'disabled', 'pending_deletion');

CREATE TABLE accounts (
  id                    uuid PRIMARY KEY,
  status                account_status NOT NULL DEFAULT 'pending',
  display_name          text,
  given_name            text,
  family_name           text,
  locale                text NOT NULL DEFAULT 'en',
  picture_url           text,
  last_login_at         timestamptz,
  deletion_requested_at timestamptz,
  disabled_reason       text,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TYPE identifier_kind AS ENUM ('email', 'phone', 'username');

CREATE TABLE account_identifiers (
  id          uuid PRIMARY KEY,
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  kind        identifier_kind NOT NULL,
  value_norm  text NOT NULL,             -- lowercased email / E.164 phone / lowercased username
  verified_at timestamptz,
  is_primary  boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT account_identifiers_value_unique UNIQUE (kind, value_norm), -- globally unique
  -- Normalisation happens in the app; the database refuses anything that
  -- escaped it, so two spellings of one email can never both exist.
  CONSTRAINT account_identifiers_email_normalised CHECK (kind <> 'email' OR (value_norm = lower(value_norm) AND value_norm = btrim(value_norm)
                             AND length(value_norm) <= 254 AND value_norm LIKE '_%@_%'))
);
CREATE INDEX account_identifiers_account ON account_identifiers (account_id);
-- At most one primary Identifier of each kind per Account.
CREATE UNIQUE INDEX account_identifiers_one_primary ON account_identifiers (account_id, kind) WHERE is_primary;

-- +goose Down
DROP TABLE account_identifiers;
DROP TYPE identifier_kind;
DROP TABLE accounts;
DROP TYPE account_status;
