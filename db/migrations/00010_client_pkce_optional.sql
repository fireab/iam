-- +goose Up
-- PKCE opt-out for confidential Clients (ADR 0007, docs/08 §1.1): PKCE S256
-- stays required unless a confidential Client is registered with
-- pkce_optional, which then relies on its secret and the nonce (RFC 9700
-- §2.1.1). Public Clients can never opt out. Used by the OpenID
-- conformance Clients, whose Basic OP plan sends no PKCE.
ALTER TABLE clients ADD COLUMN pkce_optional boolean NOT NULL DEFAULT false;
ALTER TABLE clients ADD CONSTRAINT clients_pkce_optional_confidential
  CHECK (NOT pkce_optional OR type = 'confidential');

-- +goose Down
ALTER TABLE clients DROP CONSTRAINT clients_pkce_optional_confidential;
ALTER TABLE clients DROP COLUMN pkce_optional;
