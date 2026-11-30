-- +goose Up
-- Password credential of an Account (docs/05-data-model.md §2.1,
-- docs/08-security.md §2). Global like accounts: no tenant_id, no RLS.
-- Only the argon2id PHC string is stored, never the password.

CREATE TABLE password_credentials (
  account_id    uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  hash          text NOT NULL,                 -- argon2id PHC string
  length_at_set int  NOT NULL,                 -- for Step-up when a policy minimum increases (F2)
  must_change   boolean NOT NULL DEFAULT false, -- temporary password (M5 onboarding)
  set_at        timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT password_credentials_phc CHECK (hash LIKE '$argon2id$%'),
  CONSTRAINT password_credentials_length CHECK (length_at_set > 0)
);

-- +goose Down
DROP TABLE password_credentials;
