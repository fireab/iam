-- +goose Up
-- Append-only, hash-chained audit log (docs/05-data-model.md §2.6,
-- docs/08-security.md §1.9). Each chain (a Tenant, the platform, or one
-- Account) has its own sequence: hash = sha256(prev_hash || canonical(row)).

CREATE TABLE audit_events (
  id                 uuid NOT NULL,
  occurred_at        timestamptz NOT NULL,
  chain_key          text NOT NULL,              -- tenant_id, 'platform' or 'account:<id>'
  seq                bigint NOT NULL,            -- per chain, from 1
  tenant_id          uuid,                       -- NULL = platform / account-level event
  actor_type         text NOT NULL CHECK (actor_type IN ('account', 'platform_admin', 'service_client', 'system')),
  actor_id           uuid,
  action             text NOT NULL,              -- e.g. membership.created
  target_type        text,
  target_id          uuid,
  subject_account_id uuid,                       -- whose data (user-visible activity, scrubbing)
  result             text NOT NULL CHECK (result IN ('success', 'failure')),
  reason             text,                       -- mandatory for platform_admin actions
  ip                 inet,
  user_agent         text,
  details            jsonb NOT NULL DEFAULT '{}',
  prev_hash          bytea NOT NULL,
  hash               bytea NOT NULL,
  PRIMARY KEY (occurred_at, id),
  UNIQUE (chain_key, seq, occurred_at),
  CHECK (actor_type <> 'platform_admin' OR (reason IS NOT NULL AND reason <> ''))
) PARTITION BY RANGE (occurred_at);

-- Monthly partitions are created ahead by the worker and dropped after the
-- retention period (default 12 months). The default partition guarantees an
-- insert never fails for lack of a partition.
CREATE TABLE audit_events_default PARTITION OF audit_events DEFAULT;

CREATE INDEX audit_events_chain_seq ON audit_events (chain_key, seq DESC);
CREATE INDEX audit_events_tenant_time ON audit_events (tenant_id, occurred_at DESC);
CREATE INDEX audit_events_subject_time ON audit_events (subject_account_id, occurred_at DESC)
  WHERE subject_account_id IS NOT NULL;

-- Append-only for every role, the owner and superusers included. Retention
-- drops whole partitions (DDL), which this trigger does not block. The
-- personal-data scrub job will get its own narrowly scoped path.
-- +goose StatementBegin
CREATE FUNCTION audit_events_append_only() RETURNS trigger
  LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END $$;
-- +goose StatementEnd

CREATE TRIGGER audit_events_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

-- Visibility is scoped per actor (docs/08-security.md §5): a Tenant sees only
-- its own events; account and platform scopes see everything and filter in
-- the application.
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_events
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE audit_events;
DROP FUNCTION audit_events_append_only();
