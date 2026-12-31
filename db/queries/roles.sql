-- name: InsertPermission :one
-- No row when the Client declares it already.
INSERT INTO permissions (id, client_id, tenant_id, name, description)
VALUES (@id, @client_id, @tenant_id, @name, sqlc.narg(description))
ON CONFLICT ON CONSTRAINT permissions_client_name DO NOTHING
RETURNING *;

-- name: InsertRole :one
-- No row when the Client has a Role of that name.
INSERT INTO roles (id, client_id, tenant_id, name, description)
VALUES (@id, @client_id, @tenant_id, @name, sqlc.narg(description))
ON CONFLICT ON CONSTRAINT roles_client_name DO NOTHING
RETURNING *;

-- name: GetAssignableRole :one
-- A Role as seen from the Tenant: its own Clients' Roles and the Platform
-- Clients' (RLS shows no others in tenant scope).
SELECT r.id, r.name, c.client_id
FROM roles r JOIN clients c ON c.id = r.client_id
WHERE r.id = @id AND (r.tenant_id IS NULL OR r.tenant_id = @tenant_id::uuid);

-- name: FindTenantRoles :many
-- The Roles a Tenant can give, by ID or by name: its own Clients' and those
-- of the Platform Clients it has enabled.
SELECT r.id, r.name, c.client_id
FROM roles r
JOIN clients c ON c.id = r.client_id AND c.enabled
WHERE (r.id = sqlc.narg(id)::uuid OR r.name = sqlc.narg(name)::text)
  AND (r.tenant_id = @tenant_id::uuid
       OR (r.tenant_id IS NULL AND EXISTS (
             SELECT 1 FROM tenant_client_enablements e
             WHERE e.client_id = c.id AND e.tenant_id = @tenant_id::uuid AND e.enabled)));

-- name: ListTenantRoles :many
-- All that FindTenantRoles finds.
SELECT r.id, r.name, c.name AS client_name
FROM roles r
JOIN clients c ON c.id = r.client_id AND c.enabled
WHERE r.tenant_id = @tenant_id::uuid
   OR (r.tenant_id IS NULL AND EXISTS (
         SELECT 1 FROM tenant_client_enablements e
         WHERE e.client_id = c.id AND e.tenant_id = @tenant_id::uuid AND e.enabled))
ORDER BY c.name, r.name, r.id;

-- name: ListRoleIDs :many
SELECT id FROM roles WHERE client_id = @client_id ORDER BY id;

-- name: LockRolesForDelete :exec
-- Waits for the assignments of these Roles that are not committed yet.
SELECT 1 FROM roles WHERE id = ANY(@ids::uuid[]) ORDER BY id FOR UPDATE;

-- name: DescribeRole :exec
-- A new version of the Role: its description, its Permissions or both changed.
UPDATE roles SET description = sqlc.narg(description), version = version + 1 WHERE id = @id;

-- name: DeleteRole :exec
DELETE FROM roles WHERE id = @id AND client_id = @client_id;

-- name: ListClientPermissions :many
-- A page of a Client's Permissions as seen from the Tenant, or one of them.
SELECT * FROM permissions
WHERE client_id = @client_id AND (tenant_id IS NULL OR tenant_id = @tenant_id::uuid)
  AND id > @after::uuid AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id)::uuid)
ORDER BY id LIMIT @page_size;

-- name: DescribePermission :exec
UPDATE permissions SET description = sqlc.narg(description), version = version + 1 WHERE id = @id;

-- name: TouchRolesOfPermission :many
-- The Roles that lose the Permission have a new version.
UPDATE roles SET version = version + 1
WHERE id IN (SELECT role_id FROM role_permissions WHERE permission_id = @permission_id)
RETURNING name;

-- name: DeletePermission :exec
DELETE FROM permissions WHERE id = @id AND client_id = @client_id;

-- name: ListClientRoles :many
-- A page of a Client's Roles as seen from the Tenant, or one of them.
SELECT r.id, r.name, r.description, r.version, r.created_at,
       coalesce(array_agg(p.name ORDER BY p.name) FILTER (WHERE p.name IS NOT NULL), '{}')::text[] AS permissions
FROM roles r
LEFT JOIN role_permissions rp ON rp.role_id = r.id
LEFT JOIN permissions p ON p.id = rp.permission_id
WHERE r.client_id = @client_id AND (r.tenant_id IS NULL OR r.tenant_id = @tenant_id::uuid)
  AND r.id > @after::uuid AND (sqlc.narg(id)::uuid IS NULL OR r.id = sqlc.narg(id)::uuid)
GROUP BY r.id
ORDER BY r.id LIMIT @page_size;

-- name: ListPermissionsByName :many
SELECT id, name, description FROM permissions WHERE client_id = @client_id AND name = ANY(@names::text[]);

-- name: DeleteRolePermissionsExcept :execrows
-- Takes from the Role every Permission not in keep.
DELETE FROM role_permissions
WHERE role_id = @role_id AND permission_id <> ALL(@keep::uuid[]);

-- name: InsertRolePermission :execrows
INSERT INTO role_permissions (role_id, permission_id, client_id, tenant_id)
VALUES (@role_id, @permission_id, @client_id, @tenant_id)
ON CONFLICT DO NOTHING;

-- name: LockMembershipAccount :one
-- Locked against removal until the assignment is written, and at once as
-- strongly as TouchMembership needs: a lock raised later could deadlock.
SELECT account_id, status FROM memberships WHERE id = @id AND tenant_id = @tenant_id FOR NO KEY UPDATE;

-- name: AssignRole :execrows
-- No row when the Membership holds the Role already.
INSERT INTO membership_roles (membership_id, role_id, tenant_id, assigned_by)
VALUES (@membership_id, @role_id, @tenant_id, sqlc.narg(assigned_by))
ON CONFLICT DO NOTHING;

-- name: UnassignRole :execrows
DELETE FROM membership_roles
WHERE membership_id = @membership_id AND role_id = @role_id AND tenant_id = @tenant_id;

-- name: ListMemberRoles :many
-- The Roles an active Member holds in the Tenant for one audience Client,
-- with each Role's Permissions (the roles and permissions claims).
SELECT r.name,
       coalesce(array_agg(p.name) FILTER (WHERE p.name IS NOT NULL), '{}')::text[] AS permissions
FROM memberships m
JOIN membership_roles mr ON mr.membership_id = m.id
JOIN roles r ON r.id = mr.role_id AND r.client_id = @client_id
LEFT JOIN role_permissions rp ON rp.role_id = r.id
LEFT JOIN permissions p ON p.id = rp.permission_id
WHERE m.tenant_id = @tenant_id AND m.account_id = @account_id AND m.status = 'active'
GROUP BY r.id
ORDER BY r.name;
