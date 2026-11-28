-- name: LockAuditChain :exec
-- Serialises appends to one chain for the rest of the transaction. Chains
-- live in their own lock namespace; a 32-bit hash collision only adds waiting.
SELECT pg_advisory_xact_lock(@namespace::int, hashtext(@chain_key::text));

-- name: GetAuditChainHead :one
SELECT seq, hash
FROM audit_events
WHERE chain_key = @chain_key
ORDER BY seq DESC
LIMIT 1;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (
  id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
  target_type, target_id, subject_account_id, result, reason, ip, user_agent,
  details, prev_hash, hash
) VALUES (
  @id, @occurred_at, @chain_key, @seq, @tenant_id, @actor_type, @actor_id, @action,
  @target_type, @target_id, @subject_account_id, @result, @reason, @ip, @user_agent,
  @details, @prev_hash, @hash
);

-- name: ListAuditChain :many
-- One page of a chain in sequence order, for verification.
SELECT id, occurred_at, chain_key, seq, tenant_id, actor_type, actor_id, action,
       target_type, target_id, subject_account_id, result, reason, ip, user_agent,
       details, prev_hash, hash
FROM audit_events
WHERE chain_key = @chain_key AND seq > @after_seq
ORDER BY seq
LIMIT @page_size;
