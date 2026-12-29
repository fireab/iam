-- name: GetTenantPolicyForUpdate :one
SELECT policy, version, updated_at FROM tenant_policies WHERE tenant_id = @tenant_id FOR UPDATE;

-- name: GetStoredTenantPolicy :one
SELECT policy, version, updated_at FROM tenant_policies WHERE tenant_id = @tenant_id;

-- name: GetTenantPolicy :one
SELECT policy FROM tenant_policies WHERE tenant_id = @tenant_id;

-- name: UpdateTenantPolicy :one
UPDATE tenant_policies
SET policy = @policy, version = version + 1, updated_by = sqlc.narg(updated_by), updated_at = now()
WHERE tenant_id = @tenant_id
RETURNING version;

-- name: GetClientPolicyForUpdate :one
-- tenant_id NULL: the Platform Client's row for every Tenant.
SELECT policy, version, updated_at FROM client_policies
WHERE client_id = @client_id AND tenant_id IS NOT DISTINCT FROM sqlc.narg(tenant_id)
FOR UPDATE;

-- name: GetStoredClientPolicy :one
SELECT policy, version, updated_at FROM client_policies WHERE client_id = @client_id AND tenant_id = @tenant_id::uuid;

-- name: UpsertClientPolicy :one
INSERT INTO client_policies (client_id, tenant_id, policy, updated_by)
VALUES (@client_id, sqlc.narg(tenant_id), @policy, sqlc.narg(updated_by))
ON CONFLICT ON CONSTRAINT client_policies_client_tenant DO UPDATE
SET policy = EXCLUDED.policy, version = client_policies.version + 1,
    updated_by = EXCLUDED.updated_by, updated_at = now()
RETURNING version;

-- name: GetPolicyVersions :one
-- The cheap lookup in front of the effective-policy cache. Versions only
-- grow (rows are never deleted while their Client and Tenant exist), so
-- their sum changes whenever any layer does.
SELECT tp.version AS tenant_version,
       coalesce(g.version, 0)::int AS client_version,
       coalesce(ct.version, 0)::int AS tenant_client_version
FROM tenant_policies tp
LEFT JOIN client_policies g ON g.client_id = @client_id AND g.tenant_id IS NULL
LEFT JOIN client_policies ct ON ct.client_id = @client_id AND ct.tenant_id = tp.tenant_id
WHERE tp.tenant_id = @tenant_id;

-- name: GetPolicyLayers :one
-- The layers with their versions in one statement, so a cache entry is
-- stored under the versions of exactly the content it holds.
SELECT tp.version AS tenant_version,
       coalesce(g.version, 0)::int AS client_version,
       coalesce(ct.version, 0)::int AS tenant_client_version,
       tp.policy AS tenant_policy,
       coalesce(g.policy, '{}')::jsonb AS client_policy,
       coalesce(ct.policy, '{}')::jsonb AS tenant_client_policy
FROM tenant_policies tp
LEFT JOIN client_policies g ON g.client_id = @client_id AND g.tenant_id IS NULL
LEFT JOIN client_policies ct ON ct.client_id = @client_id AND ct.tenant_id = tp.tenant_id
WHERE tp.tenant_id = @tenant_id;

-- name: ListClientPoliciesInTenant :many
-- Every Client Policy that applies in a Tenant: its own rows and the rows
-- for every Tenant of the Platform Clients it enabled, to re-check them
-- when the Tenant Policy changes.
SELECT c.client_id AS client_ref, cp.tenant_id, cp.policy,
       coalesce(g.policy, '{}')::jsonb AS client_policy
FROM client_policies cp
JOIN clients c ON c.id = cp.client_id
LEFT JOIN client_policies g ON g.client_id = cp.client_id AND g.tenant_id IS NULL AND cp.tenant_id IS NOT NULL
WHERE cp.tenant_id = @tenant_id
   OR (cp.tenant_id IS NULL AND EXISTS (
         SELECT 1 FROM tenant_client_enablements e
         WHERE e.tenant_id = @tenant_id AND e.client_id = cp.client_id AND e.enabled))
ORDER BY c.client_id, cp.tenant_id NULLS FIRST;

-- name: ListTenantPoliciesForClient :many
-- Platform scope: the policy of every Tenant that enabled the Client,
-- with the Client's row there, to check its row for every Tenant against
-- each of them.
SELECT t.slug, tp.policy AS tenant_policy, coalesce(ct.policy, '{}')::jsonb AS tenant_client_policy
FROM tenant_policies tp
JOIN tenants t ON t.id = tp.tenant_id
JOIN tenant_client_enablements e ON e.tenant_id = tp.tenant_id AND e.client_id = @client_id AND e.enabled
LEFT JOIN client_policies ct ON ct.client_id = @client_id AND ct.tenant_id = tp.tenant_id
ORDER BY t.slug;
