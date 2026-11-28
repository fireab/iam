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
  CHECK (actor_type <> 'platform_admin' OR (reason IS NOT NULL AND reason <> '')),
  -- The chain must agree with the scope of the event.
  CHECK ((tenant_id IS NOT NULL AND chain_key = tenant_id::text)
      OR (tenant_id IS NULL AND (chain_key = 'platform' OR chain_key LIKE 'account:%')))
) PARTITION BY RANGE (occurred_at);

-- The default partition guarantees an insert never fails for lack of a
-- partition; monthly partitions hold the rows so retention can drop them.
CREATE TABLE audit_events_default PARTITION OF audit_events DEFAULT;

-- (chain_key, seq) lookups use the UNIQUE (chain_key, seq, occurred_at) index.
CREATE INDEX audit_events_tenant_time ON audit_events (tenant_id, occurred_at DESC);
CREATE INDEX audit_events_subject_time ON audit_events (subject_account_id, occurred_at DESC)
  WHERE subject_account_id IS NOT NULL;

-- Append-only, in three layers:
--  1. grants: no role but the owner has UPDATE, DELETE or TRUNCATE
--     (audit_restrict_grants below; re-run it after creating partitions);
--  2. triggers: UPDATE, DELETE and TRUNCATE raise, for the owner too;
--  3. the hash chain makes any change that bypasses 1 and 2 (an owner or
--     superuser disabling triggers, detaching or dropping a partition)
--     detectable by audit.Verify, except removing the newest events, which
--     needs signed chain-head checkpoints (follow-up ticket).
-- Retention drops whole partitions (DDL). The personal-data scrub job will
-- get its own narrowly scoped path (follow-up ticket).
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

CREATE TRIGGER audit_events_no_truncate
  BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

-- audit_restrict_grants() revokes UPDATE, DELETE and TRUNCATE on audit_events
-- and all its partitions from every role but the owner (05 §2.6: "App DB
-- role: INSERT + SELECT only"). Call it after granting table rights to a role
-- and after creating partitions.
-- +goose StatementBegin
CREATE FUNCTION audit_restrict_grants() RETURNS void
  LANGUAGE plpgsql AS $$
DECLARE
  tbl regclass;
  r   record;
BEGIN
  FOR tbl IN
    SELECT 'audit_events'::regclass
    UNION ALL
    SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'audit_events'::regclass
  LOOP
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM PUBLIC', tbl);
    FOR r IN
      SELECT DISTINCT grantee FROM information_schema.role_table_grants
      WHERE table_schema = 'public' AND table_name = tbl::text
        AND privilege_type IN ('UPDATE', 'DELETE', 'TRUNCATE')
        AND grantee <> (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = tbl)
    LOOP
      EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM %I', tbl, r.grantee);
    END LOOP;
  END LOOP;
END $$;
-- +goose StatementEnd

-- audit_ensure_partitions(n) creates the monthly partitions from the current
-- month to n months ahead, if missing, then restricts grants on them. The
-- worker calls it on a schedule; the migration creates the first ones.
-- +goose StatementBegin
CREATE FUNCTION audit_ensure_partitions(months_ahead int) RETURNS void
  LANGUAGE plpgsql AS $$
DECLARE
  m    date;
  name text;
BEGIN
  FOR i IN 0..months_ahead LOOP
    m := (date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => i))::date;
    name := format('audit_events_%s', to_char(m, 'YYYY_MM'));
    IF to_regclass(name) IS NULL THEN
      EXECUTE format(
        'CREATE TABLE %I PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)',
        name, m::timestamptz AT TIME ZONE 'UTC', (m + interval '1 month')::timestamptz AT TIME ZONE 'UTC');
    END IF;
  END LOOP;
  PERFORM audit_restrict_grants();
END $$;
-- +goose StatementEnd

SELECT audit_ensure_partitions(3);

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
DROP FUNCTION audit_ensure_partitions(int);
DROP FUNCTION audit_restrict_grants();
DROP FUNCTION audit_events_append_only();
