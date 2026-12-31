-- name: LockAuditChain :exec
-- Serialises appends to one chain for the rest of the transaction. Chains
-- live in their own lock namespace; a 32-bit hash collision only adds waiting.
SELECT pg_advisory_xact_lock(@namespace::int, hashtext(@chain_key::text));

-- name: GetAuditChainHead :one
-- The last event, or where the chain continues if retention dropped it.
SELECT h.seq, h.hash FROM (
  (SELECT e.seq, e.hash FROM audit_events e WHERE e.chain_key = @chain_key ORDER BY e.seq DESC LIMIT 1)
  UNION ALL
  SELECT k.seq, k.hash FROM audit_chain_checkpoints k WHERE k.chain_key = @chain_key
) h
ORDER BY h.seq DESC
LIMIT 1;

-- name: GetAuditCheckpoint :one
SELECT seq, hash FROM audit_chain_checkpoints WHERE chain_key = @chain_key;

-- name: GetLegacyChainEnd :one
-- The last event that may have hash_version 0 or 1; 0 for none.
SELECT coalesce(max(last_seq), 0)::bigint AS last_seq FROM audit_legacy_chains WHERE chain_key = @chain_key;

-- name: ScrubAuditAccount :one
SELECT audit_scrub_account(@account_id::uuid) AS changes;

-- name: DropAuditPartitions :one
SELECT audit_drop_partitions(@keep_months::int) AS dropped;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (
  id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
  target_type, target_id, subject_account_id, result, reason, ip, user_agent,
  details, prev_hash, hash, hash_version, origin_salt, origin_hash, reason_salt, reason_hash
) VALUES (
  @id, @occurred_at, @chain_key, @seq, @tenant_id, @actor_type, @actor_id, @action,
  @target_type, @target_id, @subject_account_id, @result, @reason, @ip, @user_agent,
  @details, @prev_hash, @hash, @hash_version, @origin_salt, @origin_hash, @reason_salt, @reason_hash
);

-- name: ListAuditChain :many
-- One page of a chain in sequence order, for verification.
SELECT id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
       target_type, target_id, subject_account_id, result, reason, ip, user_agent,
       details, prev_hash, hash, hash_version, origin_salt, origin_hash, reason_salt, reason_hash
FROM audit_events
WHERE chain_key = @chain_key AND seq > @after_seq
ORDER BY seq
LIMIT @page_size;

-- name: ListTenantAuditEvents :many
-- A page of a Tenant's log, newest first. An Account named by a filter
-- matches only within the given periods (audit.Mention); a Platform Admin as
-- the actor always does.
SELECT id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
       target_type, target_id, subject_account_id, result, reason, ip, user_agent,
       details, prev_hash, hash, hash_version, origin_salt, origin_hash, reason_salt, reason_hash
FROM audit_events
WHERE chain_key = @chain_key AND tenant_id = @tenant_id AND seq < @before_seq
  AND occurred_at >= @from_time AND occurred_at < @to_time
  AND (@action::text = '' OR action = @action)
  AND (@result::text = '' OR result = @result)
  AND (cardinality(@actor_types::text[]) = 0 OR (
    actor_id = @actor_id AND actor_type = ANY (@actor_types)
    AND (actor_type <> 'account' OR EXISTS (
      SELECT 1 FROM generate_subscripts(@actor_from::timestamptz[], 1) AS i
      WHERE occurred_at BETWEEN (@actor_from::timestamptz[])[i] AND (@actor_to::timestamptz[])[i]))))
  AND (NOT @by_subject::bool OR (
    subject_account_id = @subject_account_id AND EXISTS (
      SELECT 1 FROM generate_subscripts(@subject_from::timestamptz[], 1) AS i
      WHERE occurred_at BETWEEN (@subject_from::timestamptz[])[i] AND (@subject_to::timestamptz[])[i])))
ORDER BY seq DESC
LIMIT @page_size;

-- name: ListAllAuditEvents :many
-- A page of every chain together, newest first (platform scope).
SELECT id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
       target_type, target_id, subject_account_id, result, reason, ip, user_agent,
       details, prev_hash, hash, hash_version, origin_salt, origin_hash, reason_salt, reason_hash
FROM audit_events
WHERE (occurred_at, id) < (@before_time::timestamptz, @before_id::uuid)
  AND occurred_at >= @from_time AND occurred_at < @to_time
  AND (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
  AND (@action::text = '' OR action = @action)
  AND (@result::text = '' OR result = @result)
  AND (cardinality(@actor_types::text[]) = 0 OR (actor_id = @actor_id AND actor_type = ANY (@actor_types)))
  AND (sqlc.narg(subject_account_id)::uuid IS NULL OR subject_account_id = sqlc.narg(subject_account_id)::uuid)
ORDER BY occurred_at DESC, id DESC
LIMIT @page_size;

-- name: ListAuditEventsAbout :many
-- What one action did to these Accounts in a Tenant.
SELECT id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
       target_type, target_id, subject_account_id, result, reason, ip, user_agent,
       details, prev_hash, hash, hash_version, origin_salt, origin_hash, reason_salt, reason_hash
FROM audit_events
WHERE tenant_id = @tenant_id AND action = @action AND subject_account_id = ANY (@accounts::uuid[]);

-- name: ListAccountActivity :many
-- What happened to an Account, in any Tenant and none, newest first: only the
-- given actions. Account scope: the filter on the subject is what limits it.
SELECT id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
       target_type, target_id, subject_account_id, result, reason, ip, user_agent,
       details, prev_hash, hash, hash_version, origin_salt, origin_hash, reason_salt, reason_hash
FROM audit_events
WHERE subject_account_id = @account_id AND action = ANY (@actions::text[])
  AND (occurred_at, id) < (@before_time, @before_id::uuid)
ORDER BY occurred_at DESC, id DESC
LIMIT @page_size;
