-- +goose Up
-- IAM Sessions (docs/05-data-model.md §2.4): one per browser login, global
-- like accounts (no tenant RLS). The browser holds a random token in the
-- __Host-iam_session cookie; only its SHA-256 is stored (docs/08 §4).
-- Grants arrive with the token endpoint.

CREATE TYPE session_status AS ENUM ('active', 'revoked', 'expired');

CREATE TABLE iam_sessions (
  id                   uuid PRIMARY KEY,
  token_hash           bytea NOT NULL,          -- SHA-256 of the cookie value
  account_id           uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  status               session_status NOT NULL DEFAULT 'active',
  auth_time            timestamptz NOT NULL,
  amr                  text[] NOT NULL,
  acr                  text NOT NULL,
  verified_identifiers uuid[] NOT NULL DEFAULT '{}',   -- verified during this session (Step-up)
  user_agent           text,
  ip                   inet,
  device_label         text,
  last_seen_at         timestamptz NOT NULL DEFAULT now(),
  idle_expires_at      timestamptz NOT NULL,
  expires_at           timestamptz NOT NULL,
  revoked_at           timestamptz,
  revoked_reason       text,
  created_at           timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT iam_sessions_token_hash_unique UNIQUE (token_hash),
  CONSTRAINT iam_sessions_token_hash_len CHECK (length(token_hash) = 32)
);
CREATE INDEX iam_sessions_account_active ON iam_sessions (account_id) WHERE status = 'active';

-- +goose Down
DROP TABLE iam_sessions;
DROP TYPE session_status;
