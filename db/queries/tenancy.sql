-- name: InsertTenantPolicy :exec
INSERT INTO tenant_policies (tenant_id) VALUES (@tenant_id);

-- name: GetTenant :one
SELECT * FROM tenants WHERE id = @id;

-- name: InsertMembership :one
-- No row when the Account is already a Member (the transaction stays usable).
INSERT INTO memberships (id, tenant_id, account_id, status, added_by, added_via)
VALUES (@id, @tenant_id, @account_id, @status, sqlc.narg(added_by), @added_via)
ON CONFLICT ON CONSTRAINT memberships_tenant_account DO NOTHING
RETURNING *;

-- name: GetMembership :one
SELECT * FROM memberships WHERE tenant_id = @tenant_id AND account_id = @account_id;

-- name: ListTenantMembers :many
-- Tenant-scoped user listing: joins through memberships to the global
-- accounts, so a Tenant never sees Accounts that are not its Members
-- (docs/05 §3). Filtered by tenant_id explicitly, and by RLS in tenant
-- scope. Keyset pagination by membership id (uuid v7: creation order).
SELECT m.id AS membership_id, m.status AS membership_status, m.created_at AS member_since,
       a.id AS account_id, a.status AS account_status, a.display_name,
       coalesce(e.value_norm, '')::text AS email
FROM memberships m
JOIN accounts a ON a.id = m.account_id
LEFT JOIN account_identifiers e ON e.account_id = a.id AND e.kind = 'email' AND e.is_primary
WHERE m.tenant_id = @tenant_id AND m.id > @after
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
