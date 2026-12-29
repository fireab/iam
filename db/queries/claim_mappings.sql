-- name: UpsertClaimMapping :execrows
-- No row when the mapping is there already as given.
INSERT INTO claim_mappings AS cm (id, client_id, tenant_id, claim_name, source, source_key, static_value,
                                  required_scope, in_id_token, in_access_token, in_userinfo)
VALUES (@id, @client_id, sqlc.narg(tenant_id), @claim_name, @source, sqlc.narg(source_key), sqlc.narg(static_value),
        @required_scope, @in_id_token, @in_access_token, @in_userinfo)
ON CONFLICT ON CONSTRAINT claim_mappings_claim DO UPDATE
SET source = EXCLUDED.source, source_key = EXCLUDED.source_key, static_value = EXCLUDED.static_value,
    required_scope = EXCLUDED.required_scope, in_id_token = EXCLUDED.in_id_token,
    in_access_token = EXCLUDED.in_access_token, in_userinfo = EXCLUDED.in_userinfo, updated_at = now()
WHERE (cm.source, cm.source_key, cm.static_value, cm.required_scope, cm.in_id_token, cm.in_access_token, cm.in_userinfo)
  IS DISTINCT FROM (EXCLUDED.source, EXCLUDED.source_key, EXCLUDED.static_value, EXCLUDED.required_scope,
                    EXCLUDED.in_id_token, EXCLUDED.in_access_token, EXCLUDED.in_userinfo);

-- name: DeleteClaimMapping :execrows
DELETE FROM claim_mappings
WHERE client_id = @client_id AND tenant_id IS NOT DISTINCT FROM sqlc.narg(tenant_id)::uuid AND claim_name = @claim_name;

-- name: EffectiveClaimMappings :many
-- A Client's mappings in one Tenant: per claim the Tenant's own row, else
-- the one for every Tenant.
SELECT DISTINCT ON (claim_name) *
FROM claim_mappings
WHERE client_id = @client_id AND (tenant_id = @tenant_id::uuid OR tenant_id IS NULL)
ORDER BY claim_name, tenant_id NULLS LAST;

-- name: ListTenantClaimMappings :many
SELECT * FROM claim_mappings WHERE client_id = @client_id AND tenant_id = @tenant_id::uuid ORDER BY claim_name;

-- name: DeleteMappingsNeedingScope :many
DELETE FROM claim_mappings WHERE client_id = @client_id AND required_scope = @scope RETURNING claim_name;

-- name: LockClaimMappings :exec
-- Serialises changes of one Client's mappings in one Tenant.
SELECT pg_advisory_xact_lock(hashtextextended(@lock_key::text, 0));
