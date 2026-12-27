-- +goose Up
-- Passkeys (docs/04 F13, docs/05 §2.1, docs/08 §2, 123ru7v3chq).
-- Credentials belong to the global Account (ADR 0002), like
-- totp_credentials: no Tenant column and no tenant RLS.
CREATE TABLE webauthn_credentials (
  id              uuid PRIMARY KEY,
  account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  credential_id   bytea NOT NULL UNIQUE,       -- the authenticator's ID for it
  public_key      bytea NOT NULL,              -- COSE key; the private key never leaves the authenticator
  sign_count      bigint NOT NULL DEFAULT 0,   -- the highest seen; 0 for authenticators that do not count
  aaguid          uuid,                        -- authenticator model, if it tells
  transports      text[] NOT NULL DEFAULT '{}',
  backup_eligible boolean NOT NULL,            -- synced (amr swk) or bound to one device (hwk); never changes
  label           text,
  last_used_at    timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webauthn_credentials_account ON webauthn_credentials (account_id);

-- +goose Down
DROP TABLE webauthn_credentials;
