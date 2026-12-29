-- +goose Up
-- Webhooks (docs/03 §9, docs/05 §2.6, 123ru7v3k7h): the Tenants' endpoints
-- and one delivery per endpoint and event, sent and retried by the worker.
CREATE TABLE webhook_endpoints (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  url         text NOT NULL,
  event_types text[] NOT NULL,
  secret_enc  bytea NOT NULL,                 -- sealed with the master key
  key_version int NOT NULL,
  enabled     boolean NOT NULL DEFAULT true,
  version     bigint NOT NULL DEFAULT 1,      -- the ETag
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT webhook_endpoints_event_types CHECK (cardinality(event_types) > 0)
);
CREATE INDEX webhook_endpoints_tenant ON webhook_endpoints (tenant_id);

CREATE TABLE webhook_deliveries (
  id               uuid PRIMARY KEY,
  -- No foreign key: it would hold the endpoint for as long as a dispatch
  -- batch runs (up to a minute), and deleting the endpoint would wait. A
  -- delivery written just after its endpoint went is dropped when due.
  endpoint_id      uuid NOT NULL,
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  event_id         uuid NOT NULL REFERENCES outbox_events(id), -- the payload, kept as long as this row
  attempt          int NOT NULL DEFAULT 0,    -- since queued_at
  status           text NOT NULL DEFAULT 'pending',
  next_attempt_at  timestamptz DEFAULT now(), -- while one runs: when it counts as lost
  last_status_code int,
  last_error       text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  queued_at        timestamptz NOT NULL DEFAULT now(), -- the 24 h of retries start here; a replay renews it
  CONSTRAINT webhook_deliveries_status CHECK (status IN ('pending', 'delivered', 'failed')),
  CONSTRAINT webhook_deliveries_next CHECK ((status = 'pending') = (next_attempt_at IS NOT NULL)),
  CONSTRAINT webhook_deliveries_once UNIQUE (endpoint_id, event_id)
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at) WHERE status = 'pending';
CREATE INDEX webhook_deliveries_event ON webhook_deliveries (event_id);
CREATE INDEX webhook_deliveries_log ON webhook_deliveries (endpoint_id, id);
CREATE INDEX webhook_deliveries_tenant ON webhook_deliveries (tenant_id);
CREATE INDEX webhook_deliveries_created ON webhook_deliveries (created_at);

ALTER TABLE webhook_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_endpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webhook_endpoints
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));
ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webhook_deliveries
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE webhook_deliveries;
DROP TABLE webhook_endpoints;
