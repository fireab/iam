-- +goose Up
-- client_secret_post (RFC 6749 §2.3.1) for confidential Clients, beside
-- client_secret_basic: the same hashed secret, sent in the form body
-- instead of the Basic header. Each Client is held to its method
-- (docs/08 §1.7).
ALTER TABLE clients DROP CONSTRAINT clients_auth_method;
ALTER TABLE clients ADD CONSTRAINT clients_auth_method CHECK (
  (type = 'public' AND token_endpoint_auth = 'none') OR
  (type <> 'public' AND token_endpoint_auth IN ('private_key_jwt', 'client_secret_basic', 'client_secret_post')));

-- +goose Down
ALTER TABLE clients DROP CONSTRAINT clients_auth_method;
ALTER TABLE clients ADD CONSTRAINT clients_auth_method CHECK (
  (type = 'public' AND token_endpoint_auth = 'none') OR
  (type <> 'public' AND token_endpoint_auth IN ('private_key_jwt', 'client_secret_basic')));
