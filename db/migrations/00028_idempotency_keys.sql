-- +goose Up
-- Idempotency-Key of the Management API (docs/07 §1, docs/05 §2.6,
-- 123ru7v3k7d). Not a tenant table: a key belongs to its caller.
CREATE TABLE idempotency_keys (
  caller       text NOT NULL,             -- client:<uuid>
  key          text NOT NULL,
  -- HMAC, not a plain hash: a body may hold a temporary password, which a
  -- plain hash would let someone with the table guess.
  request_mac  bytea NOT NULL,
  key_version  int NOT NULL,              -- master key of request_mac and response_enc
  status_code  int,                       -- NULL while the first request runs
  response_enc bytea,                     -- an answer may show a secret once
  expires_at   timestamptz NOT NULL,      -- a running request's lease, then 24 h
  PRIMARY KEY (caller, key),
  CONSTRAINT idempotency_keys_answered CHECK ((status_code IS NULL) = (response_enc IS NULL))
);
CREATE INDEX idempotency_keys_expiry ON idempotency_keys (expires_at);

-- +goose Down
DROP TABLE idempotency_keys;
