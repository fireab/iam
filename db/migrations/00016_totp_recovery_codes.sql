-- +goose Up
-- TOTP and recovery codes (docs/04 F13, docs/05 §2.1, docs/08 §2,
-- 123ru7v3chm). Credentials belong to the global Account (ADR 0002), like
-- password_credentials: no Tenant column and no tenant RLS.
CREATE TABLE totp_credentials (
  id             uuid PRIMARY KEY,
  account_id     uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  secret_enc     bytea NOT NULL,          -- envelope-encrypted seed (AAD: credential + Account ID)
  key_version    int   NOT NULL,
  label          text,
  last_used_step bigint,                  -- the newest accepted time step: older or equal steps are replays
  confirmed_at   timestamptz,             -- NULL: enrollment not confirmed yet, never used to verify
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX totp_credentials_account ON totp_credentials (account_id);

CREATE TABLE recovery_codes (
  id          uuid PRIMARY KEY,
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code_hash   bytea NOT NULL,             -- HMAC-SHA256 under a key derived from the master key
  key_version int   NOT NULL,             -- the master key version of that key
  used_at     timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT recovery_codes_hash_len CHECK (length(code_hash) = 32)
);
CREATE INDEX recovery_codes_account ON recovery_codes (account_id) WHERE used_at IS NULL;

-- +goose Down
DROP TABLE recovery_codes;
DROP TABLE totp_credentials;
