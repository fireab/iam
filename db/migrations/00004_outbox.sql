-- +goose Up
-- Transactional outbox (docs/05-data-model.md §2.6, docs/02-architecture.md
-- §3): events are written in the same transaction as the change, then the
-- worker delivers them (webhooks, email, SMS, back-channel logout).

CREATE TABLE outbox_events (
  id              uuid PRIMARY KEY,
  tenant_id       uuid,                       -- NULL = platform event
  type            text NOT NULL,              -- e.g. membership.created
  payload         jsonb NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  processed_at    timestamptz,                -- delivered (or handed to a fan-out)
  attempts        int NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error      text,
  dead_at         timestamptz                 -- gave up after the maximum attempts
);
CREATE INDEX outbox_events_pending ON outbox_events (next_attempt_at)
  WHERE processed_at IS NULL AND dead_at IS NULL;
CREATE INDEX outbox_events_processed ON outbox_events (processed_at)
  WHERE processed_at IS NOT NULL;

ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON outbox_events
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- The worker creates audit partitions while connected as the application
-- role, which has no CREATE right on the schema. Run the function with its
-- owner's rights; it takes only a month count and pins its search_path.
ALTER FUNCTION audit_ensure_partitions(int) SECURITY DEFINER SET search_path = public, pg_temp;
ALTER FUNCTION audit_restrict_grants() SET search_path = public, pg_temp;

-- +goose Down
ALTER FUNCTION audit_restrict_grants() RESET search_path;
ALTER FUNCTION audit_ensure_partitions(int) SECURITY INVOKER;
ALTER FUNCTION audit_ensure_partitions(int) RESET search_path;
DROP TABLE outbox_events;
