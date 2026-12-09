-- +goose Up
-- Active Tenant resolution step 3 (docs/03 §5): the last-used Tenant of an
-- Account and Client is the Tenant of their most recently used Grant.
CREATE INDEX grants_account_client_last_used ON grants (account_id, client_id, last_used_at DESC);

-- +goose Down
DROP INDEX grants_account_client_last_used;
