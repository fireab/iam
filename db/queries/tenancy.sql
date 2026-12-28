-- name: InsertTenantPolicy :exec
INSERT INTO tenant_policies (tenant_id) VALUES (@tenant_id);

-- name: GetTenant :one
SELECT * FROM tenants WHERE id = @id;

-- name: InsertMembership :one
-- No row when the Account is already a Member (the transaction stays usable).
INSERT INTO memberships (id, tenant_id, account_id, status, added_by, added_via, attributes)
VALUES (@id, @tenant_id, @account_id, @status, sqlc.narg(added_by), @added_via, @attributes)
ON CONFLICT ON CONSTRAINT memberships_tenant_account DO NOTHING
RETURNING *;

-- name: GetMembership :one
SELECT * FROM memberships WHERE tenant_id = @tenant_id AND account_id = @account_id;

-- name: ListTenantMembers :many
-- Tenant-scoped user listing: joins through memberships to the global
-- accounts, so a Tenant never sees Accounts that are not its Members
-- (docs/05 §3). Filtered by tenant_id explicitly, and by RLS in tenant
-- scope. Keyset pagination by membership id (uuid v7: creation order).
-- attributes is a filter, {} for none. It is applied to the rows of the
-- Tenant's index: row-level security keeps @> off the GIN index (docs/05 §3).
SELECT m.id AS membership_id, m.status AS membership_status, m.created_at AS member_since,
       a.id AS account_id, a.status AS account_status, a.display_name,
       coalesce(e.value_norm, '')::text AS email
FROM memberships m
JOIN accounts a ON a.id = m.account_id
LEFT JOIN account_identifiers e ON e.account_id = a.id AND e.kind = 'email' AND e.is_primary
WHERE m.tenant_id = @tenant_id AND m.id > @after AND m.attributes @> @attributes::jsonb
ORDER BY m.id
LIMIT @page_size;

-- name: ListAccountMemberships :many
-- An Account's Tenants (account scope; for the tenant chooser in F4).
SELECT m.id AS membership_id, m.status AS membership_status,
       t.id AS tenant_id, t.slug, t.name, t.status AS tenant_status
FROM memberships m
JOIN tenants t ON t.id = m.tenant_id
WHERE m.account_id = @account_id
ORDER BY t.slug;

-- name: ListEligibleTenants :many
-- The Tenants an Account may sign in to with a Client (Active Tenant
-- resolution, docs/03 §5): active Membership in an active Tenant, and the
-- Client is the Tenant's own (Tenant Client) or enabled there (Platform
-- Client). Account scope.
SELECT t.id, t.slug, t.name
FROM memberships m
JOIN tenants t ON t.id = m.tenant_id
WHERE m.account_id = @account_id AND m.status = 'active' AND t.status = 'active'
  AND CASE
        WHEN sqlc.narg(owner_tenant_id)::uuid IS NOT NULL THEN t.id = sqlc.narg(owner_tenant_id)::uuid
        ELSE EXISTS (SELECT 1 FROM tenant_client_enablements e
                     WHERE e.tenant_id = t.id AND e.client_id = @client_id AND e.enabled)
      END
ORDER BY t.slug;

-- name: LastUsedTenant :one
-- The Tenant the Account last signed in to with the Client (account scope).
SELECT tenant_id FROM last_used_tenants WHERE account_id = @account_id AND client_id = @client_id;

-- name: SetLastUsedTenant :exec
INSERT INTO last_used_tenants (account_id, client_id, tenant_id) VALUES (@account_id, @client_id, @tenant_id)
ON CONFLICT ON CONSTRAINT last_used_tenants_pkey DO UPDATE SET tenant_id = EXCLUDED.tenant_id, updated_at = now();

-- name: SetMembershipStatus :one
-- No row when there is no Membership or it already has the status.
UPDATE memberships SET status = @status, updated_at = now()
WHERE tenant_id = @tenant_id AND account_id = @account_id AND status <> @status
RETURNING *;

-- name: LockMembership :one
-- Holds off Role assignments (they lock the row FOR KEY SHARE) until the
-- Membership is gone.
SELECT id FROM memberships WHERE tenant_id = @tenant_id AND account_id = @account_id FOR UPDATE;

-- name: ListMembershipRoleNames :many
-- Every Role a Membership holds, as client_id/role.
SELECT (c.client_id || '/' || r.name)::text AS role
FROM membership_roles mr
JOIN roles r ON r.id = mr.role_id
JOIN clients c ON c.id = r.client_id
WHERE mr.membership_id = @membership_id AND mr.tenant_id = @tenant_id
ORDER BY 1;

-- name: DeleteMembership :one
DELETE FROM memberships WHERE tenant_id = @tenant_id AND account_id = @account_id
RETURNING *;
