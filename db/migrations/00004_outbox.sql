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

-- Last completed run of each scheduled worker job, so a job runs once per
-- interval across all workers, not once per worker.
CREATE TABLE worker_job_runs (
  name        text PRIMARY KEY,
  last_run_at timestamptz NOT NULL
);

-- The worker creates audit partitions while connected as the application
-- role, which has no CREATE right on the schema, so the function runs with
-- its owner's rights. It is hardened: pinned search_path, bounded argument,
-- and EXECUTE only for roles that may write audit events.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_ensure_partitions(months_ahead int) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  m    date;
  name text;
BEGIN
  IF months_ahead < 0 OR months_ahead > 12 THEN
    RAISE EXCEPTION 'months_ahead must be between 0 and 12';
  END IF;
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

-- audit_restrict_grants() now also limits EXECUTE on audit_ensure_partitions
-- to the roles that may insert audit events (the app and worker roles).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_restrict_grants() RETURNS void
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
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

  REVOKE EXECUTE ON FUNCTION audit_ensure_partitions(int) FROM PUBLIC;
  FOR r IN
    SELECT DISTINCT grantee FROM information_schema.role_table_grants
    WHERE table_schema = 'public' AND table_name = 'audit_events' AND privilege_type = 'INSERT'
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION audit_ensure_partitions(int) TO %I', r.grantee);
  END LOOP;
END $$;
-- +goose StatementEnd

SELECT audit_restrict_grants();

-- +goose Down
ALTER FUNCTION audit_restrict_grants() RESET search_path;
ALTER FUNCTION audit_ensure_partitions(int) SECURITY INVOKER;
ALTER FUNCTION audit_ensure_partitions(int) RESET search_path;
GRANT EXECUTE ON FUNCTION audit_ensure_partitions(int) TO PUBLIC;
DROP TABLE worker_job_runs;
DROP TABLE outbox_events;
