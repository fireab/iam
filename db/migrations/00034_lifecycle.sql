-- +goose Up
-- Lifecycle jobs (docs/04-flows.md F15, docs/05-data-model.md §5): purge of
-- Accounts and Tenants, retention, and what the audit log needs for both.

-- When an Orphaned Account was told that it will be purged.
ALTER TABLE accounts ADD COLUMN orphan_warned_at timestamptz;

-- Nothing wrote last_login_at before; the sessions know.
UPDATE accounts a SET last_login_at = s.last
FROM (SELECT account_id, max(auth_time) AS last FROM iam_sessions GROUP BY account_id) s
WHERE s.account_id = a.id AND a.last_login_at IS NULL;

CREATE INDEX accounts_deletion_due ON accounts (deletion_requested_at) WHERE deletion_requested_at IS NOT NULL;
CREATE INDEX tenants_purge_due ON tenants (purge_after) WHERE status = 'suspended';

-- What a purge follows from the row it deletes.
CREATE INDEX iam_sessions_account ON iam_sessions (account_id);
CREATE INDEX grants_account ON grants (account_id);
CREATE INDEX refresh_tokens_parent ON refresh_tokens (parent_id) WHERE parent_id IS NOT NULL;

-- A notice holds what a Platform Admin wrote; the purge finds it by Account.
CREATE INDEX outbox_events_notices ON outbox_events ((payload->>'account_id')) WHERE type = 'account.security_notice';

-- Personal data in the audit log. The hash of an event no longer covers its
-- personal data itself but a salted hash of it: the origin (ip, user_agent)
-- and the reason, each with a salt of its own. Scrubbing deletes the data and
-- the salt. The chain still verifies, and the hash that stays cannot be used
-- to guess the data.
--   hash_version 2: as above
--   hash_version 1: written before this; the hash covers the data
--   hash_version 0: a scrubbed version 1; only its place in the chain verifies
ALTER TABLE audit_events
  ADD COLUMN hash_version smallint NOT NULL DEFAULT 1 CHECK (hash_version BETWEEN 0 AND 2),
  ADD COLUMN origin_salt  bytea,
  ADD COLUMN origin_hash  bytea,
  ADD COLUMN reason_salt  bytea,
  ADD COLUMN reason_hash  bytea;

-- A Platform Admin's reason is required, unless it was scrubbed.
-- +goose StatementBegin
DO $$
DECLARE
  name text;
BEGIN
  SELECT conname INTO STRICT name FROM pg_constraint
  WHERE conrelid = 'audit_events'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%platform_admin%reason%';
  EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', name);
END $$;
-- +goose StatementEnd
ALTER TABLE audit_events ADD CONSTRAINT audit_events_admin_reason CHECK (
  actor_type <> 'platform_admin' OR (reason IS NOT NULL AND reason <> '')
  OR hash_version = 0 OR (reason_hash IS NOT NULL AND reason_salt IS NULL));

-- For scrubbing what an Account did, not only what was done to it.
CREATE INDEX audit_events_actor ON audit_events (actor_id) WHERE actor_id IS NOT NULL;

-- Where a chain continues once retention has dropped its oldest events: the
-- last event dropped.
CREATE TABLE audit_chain_checkpoints (
  chain_key  text PRIMARY KEY,
  seq        bigint NOT NULL,
  hash       bytea NOT NULL,
  dropped_at timestamptz NOT NULL DEFAULT now()
);

-- How far a chain goes that began before hash_version 2. Only events up to
-- there may have a lower one, or calling an event old would hide an edit.
CREATE TABLE audit_legacy_chains (
  chain_key text PRIMARY KEY,
  last_seq  bigint NOT NULL
);
INSERT INTO audit_legacy_chains SELECT chain_key, max(seq) FROM audit_events GROUP BY chain_key;

-- Chain keys are Tenant and Account IDs: a Tenant sees its own only.
ALTER TABLE audit_chain_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_chain_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY own_chain ON audit_chain_checkpoints
  USING (public.app_scope() IN ('platform', 'account') OR chain_key = public.app_tenant_id()::text);
ALTER TABLE audit_legacy_chains ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_legacy_chains FORCE ROW LEVEL SECURITY;
CREATE POLICY own_chain ON audit_legacy_chains
  USING (public.app_scope() IN ('platform', 'account') OR chain_key = public.app_tenant_id()::text);

-- The one change an event allows: its personal data goes and nothing else
-- changes. Only the table's owner has the right to UPDATE, so only
-- audit_scrub_account, below, gets here.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  want      record;
  scrubbing uuid;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    want := OLD;
    IF NEW.ip IS NULL AND NEW.user_agent IS NULL AND NEW.origin_salt IS NULL THEN
      want.ip := NULL; want.user_agent := NULL; want.origin_salt := NULL;
    END IF;
    IF NEW.reason IS NULL AND NEW.reason_salt IS NULL THEN
      want.reason := NULL; want.reason_salt := NULL;
    END IF;
    IF OLD.hash_version = 1 THEN
      want.hash_version := 0;
    END IF;
    scrubbing := nullif(current_setting('app.audit_scrub', true), '')::uuid;
    IF NEW IS NOT DISTINCT FROM want AND scrubbing IN (OLD.subject_account_id, OLD.actor_id)
      AND NOT EXISTS (SELECT 1 FROM accounts WHERE id = scrubbing)
    THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END $$;
-- +goose StatementEnd

-- audit_scrub_account(a) removes the personal data of a purged Account from
-- the audit log and returns from how many events: where a request came from,
-- if the Account made it (as a Platform Admin too) or nobody else is known to have, and the reasons
-- given about the Account. IDs, action, time and result stay. It refuses an
-- Account that still exists.
-- +goose StatementBegin
CREATE FUNCTION audit_scrub_account(a uuid) RETURNS bigint
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  n bigint;
  m bigint;
BEGIN
  IF app_scope() IS DISTINCT FROM 'platform' THEN
    RAISE EXCEPTION 'audit_scrub_account needs platform scope' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF a IS NULL OR EXISTS (SELECT 1 FROM accounts WHERE id = a) THEN
    RAISE EXCEPTION 'audit_scrub_account: the Account is not purged' USING ERRCODE = 'object_not_in_prerequisite_state';
  END IF;
  PERFORM set_config('app.audit_scrub', a::text, true);
  UPDATE audit_events
  SET ip = NULL, user_agent = NULL, origin_salt = NULL,
      hash_version = CASE hash_version WHEN 1 THEN 0 ELSE hash_version END
  WHERE (ip IS NOT NULL OR user_agent IS NOT NULL)
    AND ((actor_type IN ('account', 'platform_admin') AND actor_id = a)
      OR (subject_account_id = a AND (actor_type = 'system' OR (actor_type = 'account' AND actor_id IS NULL))));
  GET DIAGNOSTICS n = ROW_COUNT;
  UPDATE audit_events
  SET reason = NULL, reason_salt = NULL,
      hash_version = CASE hash_version WHEN 1 THEN 0 ELSE hash_version END
  WHERE reason IS NOT NULL AND subject_account_id = a;
  GET DIAGNOSTICS m = ROW_COUNT;
  PERFORM set_config('app.audit_scrub', '', true);
  RETURN n + m;
END $$;
-- +goose StatementEnd

-- audit_drop_partitions(keep) drops the monthly partitions whose events are
-- all older than keep months, and returns how many. It never keeps less than
-- 12 months, whoever asks. Each chain gets a checkpoint first.
-- +goose StatementBegin
CREATE FUNCTION audit_drop_partitions(keep_months int) RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  cutoff date;
  part   text;
  parts  text[];
  tries  int := 0;
BEGIN
  IF app_scope() IS DISTINCT FROM 'platform' THEN
    RAISE EXCEPTION 'audit_drop_partitions needs platform scope' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF keep_months IS NULL OR keep_months < 12 OR keep_months > 120 THEN
    RAISE EXCEPTION 'keep_months must be between 12 and 120';
  END IF;
  cutoff := ((now() AT TIME ZONE 'UTC') - make_interval(months => keep_months))::date;
  SELECT coalesce(array_agg(c.relname::text ORDER BY c.relname), '{}') INTO parts
  FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
  WHERE i.inhparent = 'audit_events'::regclass AND c.relname ~ '^audit_events_[0-9]{4}_[0-9]{2}$'
    AND to_date(right(c.relname, 7), 'YYYY_MM') + interval '1 month' <= cutoff;
  FOREACH part IN ARRAY parts LOOP
    EXECUTE format(
      'INSERT INTO audit_chain_checkpoints AS k (chain_key, seq, hash)
       SELECT DISTINCT ON (chain_key) chain_key, seq, hash FROM %I ORDER BY chain_key, seq DESC
       ON CONFLICT (chain_key) DO UPDATE SET seq = EXCLUDED.seq, hash = EXCLUDED.hash, dropped_at = now()
       WHERE k.seq < EXCLUDED.seq', part);
  END LOOP;
  -- Last, since it keeps everybody from the log until the end of the
  -- transaction. It never queues for the lock: whoever came after would wait
  -- behind it, and could deadlock with it.
  WHILE cardinality(parts) > 0 LOOP
    BEGIN
      LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE NOWAIT;
      EXIT;
    EXCEPTION WHEN lock_not_available THEN
      tries := tries + 1;
      IF tries >= 100 THEN
        RAISE;
      END IF;
      PERFORM pg_sleep(0.05);
    END;
  END LOOP;
  FOREACH part IN ARRAY parts LOOP
    EXECUTE format('DROP TABLE %I', part);
  END LOOP;
  RETURN cardinality(parts);
END $$;
-- +goose StatementEnd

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
    IF tbl <> 'audit_events'::regclass THEN
      EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
      EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
      IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = tbl AND polname = 'tenant_isolation') THEN
        EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id))', tbl);
      END IF;
    END IF;
  END LOOP;

  -- Only audit_drop_partitions writes checkpoints, and only the migration the
  -- legacy chains.
  REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_chain_checkpoints, audit_legacy_chains FROM PUBLIC;
  FOR r IN
    SELECT DISTINCT grantee, table_name FROM information_schema.role_table_grants
    WHERE table_schema = 'public' AND table_name IN ('audit_chain_checkpoints', 'audit_legacy_chains')
      AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')
      AND grantee <> (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'audit_chain_checkpoints'::regclass)
  LOOP
    EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON %I FROM %I', r.table_name, r.grantee);
  END LOOP;

  REVOKE EXECUTE ON FUNCTION audit_ensure_partitions(int), audit_drop_partitions(int), audit_scrub_account(uuid) FROM PUBLIC;
  FOR r IN
    SELECT DISTINCT grantee FROM information_schema.role_table_grants
    WHERE table_schema = 'public' AND table_name = 'audit_events' AND privilege_type = 'INSERT'
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION audit_ensure_partitions(int), audit_drop_partitions(int), audit_scrub_account(uuid) TO %I', r.grantee);
  END LOOP;
END $$;
-- +goose StatementEnd

SELECT audit_restrict_grants();

-- +goose Down
-- Events written meanwhile (hash_version 2), and older ones that were
-- scrubbed, no longer verify afterwards.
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
    IF tbl <> 'audit_events'::regclass THEN
      EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
      EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
      IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = tbl AND polname = 'tenant_isolation') THEN
        EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id))', tbl);
      END IF;
    END IF;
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
DROP FUNCTION audit_drop_partitions(int);
DROP FUNCTION audit_scrub_account(uuid);
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger
  LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END $$;
-- +goose StatementEnd
ALTER FUNCTION audit_events_append_only() RESET search_path;
DROP TABLE audit_legacy_chains;
DROP TABLE audit_chain_checkpoints;
DROP INDEX audit_events_actor;
ALTER TABLE audit_events DROP CONSTRAINT audit_events_admin_reason;
ALTER TABLE audit_events ADD CHECK (actor_type <> 'platform_admin' OR (reason IS NOT NULL AND reason <> '')) NOT VALID;
ALTER TABLE audit_events
  DROP COLUMN reason_hash, DROP COLUMN reason_salt, DROP COLUMN origin_hash, DROP COLUMN origin_salt, DROP COLUMN hash_version;
DROP INDEX outbox_events_notices;
DROP INDEX refresh_tokens_parent;
DROP INDEX grants_account;
DROP INDEX iam_sessions_account;
DROP INDEX tenants_purge_due;
DROP INDEX accounts_deletion_due;
ALTER TABLE accounts DROP COLUMN orphan_warned_at;
