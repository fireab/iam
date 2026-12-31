-- name: InsertTenantPolicy :exec
INSERT INTO tenant_policies (tenant_id) VALUES (@tenant_id);

-- name: GetTenant :one
SELECT * FROM tenants WHERE id = @id;

-- name: InsertMembership :one
-- No row when the Account is already a Member (the transaction stays usable).
INSERT INTO memberships (id, tenant_id, account_id, status, added_by, added_via, attributes, tenant_admin)
VALUES (@id, @tenant_id, @account_id, @status, sqlc.narg(added_by), @added_via, @attributes, @tenant_admin)
ON CONFLICT ON CONSTRAINT memberships_tenant_account DO NOTHING
RETURNING *;

-- name: GetMembership :one
SELECT * FROM memberships WHERE tenant_id = @tenant_id AND account_id = @account_id;

-- name: ListMembers :many
-- Tenant-scoped user listing: joins through memberships to the global
-- accounts, so a Tenant never sees Accounts that are not its Members
-- (docs/05 §3). Filtered by tenant_id explicitly, and by RLS in tenant
-- scope. Keyset pagination by membership id (uuid v7: creation order).
-- While a Membership is pending, profile, email and phone are what its
-- Invitation holds, never the Account's, and the identifier filter matches
-- only those: anything else would tell that the Account existed (docs/07 §3).
-- attributes is a filter, {} for none. It is applied to the rows of the
-- Tenant's index: row-level security keeps @> off the GIN index (docs/05 §3).
SELECT sqlc.embed(m),
       (CASE WHEN m.status = 'pending' THEN coalesce(i.profile, '{}')
             ELSE jsonb_strip_nulls(jsonb_build_object('name', a.display_name, 'given_name', a.given_name,
                    'family_name', a.family_name, 'picture', a.picture_url, 'locale', a.locale)) END)::jsonb AS profile,
       coalesce(CASE WHEN m.status <> 'pending' THEN e.value_norm WHEN i.channel = 'email' THEN i.identifier END, '')::text AS email,
       coalesce(CASE WHEN m.status <> 'pending' THEN p.value_norm WHEN i.channel = 'sms' THEN i.identifier END, '')::text AS phone
FROM memberships m
JOIN accounts a ON a.id = m.account_id
LEFT JOIN account_identifiers e ON e.account_id = a.id AND e.kind = 'email' AND e.is_primary
LEFT JOIN account_identifiers p ON p.account_id = a.id AND p.kind = 'phone' AND p.is_primary
LEFT JOIN LATERAL (
  SELECT v.profile, v.channel, v.identifier FROM invitations v
  WHERE v.membership_id = m.id AND v.tenant_id = m.tenant_id AND m.status = 'pending'
  ORDER BY v.id DESC LIMIT 1) i ON true
WHERE m.tenant_id = @tenant_id AND m.id > @after AND m.attributes @> @attributes::jsonb
  AND (sqlc.narg(id)::uuid IS NULL OR m.id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(status)::membership_status IS NULL OR m.status = sqlc.narg(status)::membership_status)
  AND (sqlc.narg(role_id)::uuid IS NULL OR EXISTS (
        SELECT 1 FROM membership_roles mr
        WHERE mr.membership_id = m.id AND mr.tenant_id = m.tenant_id AND mr.role_id = sqlc.narg(role_id)::uuid))
  AND (sqlc.narg(identifier)::text IS NULL
       OR sqlc.narg(identifier)::text = CASE WHEN m.status = 'pending' THEN i.identifier END
       OR (m.status <> 'pending' AND sqlc.narg(identifier)::text IN (e.value_norm, p.value_norm)))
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
UPDATE memberships SET status = @status, version = version + 1, updated_at = now()
WHERE tenant_id = @tenant_id AND account_id = @account_id AND status <> @status
RETURNING *;

-- name: TouchMembership :exec
-- Its Roles changed, so it has a new version.
UPDATE memberships SET version = version + 1, updated_at = now() WHERE id = @id AND tenant_id = @tenant_id;

-- name: HoldMembership :one
-- Keeps an active Membership from being suspended or removed until the
-- transaction ends, and its Tenant from being suspended.
SELECT m.id FROM memberships m JOIN tenants t ON t.id = m.tenant_id
WHERE m.tenant_id = @tenant_id AND m.account_id = @account_id AND m.status = 'active' AND t.status = 'active'
FOR SHARE;

-- name: LockMembership :one
-- Holds off Role assignments (they lock the row too) until the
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

-- name: TouchMembersWithRoles :many
-- Gives every Member who has one of the Roles, but those in skip, a new
-- version: the Roles are about to go.
WITH holders AS ( -- always in the same order, or two deletions could wait for each other
  SELECT m.id FROM memberships m
  WHERE m.tenant_id = @tenant_id AND m.id <> ALL(@skip::uuid[])
    AND EXISTS (SELECT 1 FROM membership_roles mr WHERE mr.membership_id = m.id AND mr.role_id = ANY(@roles::uuid[]))
  ORDER BY m.id FOR NO KEY UPDATE
)
UPDATE memberships SET version = memberships.version + 1, updated_at = now()
FROM holders WHERE memberships.id = holders.id
RETURNING memberships.id;

-- name: ListAcceptedMemberships :many
-- The Memberships of these Accounts in a Tenant that are not pending.
SELECT id, account_id FROM memberships
WHERE tenant_id = @tenant_id AND account_id = ANY (@accounts::uuid[]) AND status <> 'pending';

-- name: ListOwnMemberships :many
-- What the account portal shows: the Account's active Memberships and those
-- waiting for an answer, in Tenants that are active. Account scope.
SELECT m.id, m.status, m.attributes, m.tenant_admin, m.version, m.created_at, t.id AS tenant_id, t.slug, t.name,
       (SELECT i.id FROM invitations i
        WHERE i.tenant_id = m.tenant_id AND i.membership_id = m.id AND i.status = 'pending' AND i.expires_at > now()
        ORDER BY i.created_at DESC LIMIT 1) AS invitation_id,
       (SELECT coalesce(array_agg(d.key ORDER BY d.key), '{}')::text[] FROM tenant_attribute_defs d
        WHERE d.tenant_id = m.tenant_id AND d.user_editable) AS editable
FROM memberships m
JOIN tenants t ON t.id = m.tenant_id
WHERE m.account_id = @account_id AND m.status IN ('pending', 'active') AND t.status = 'active'
ORDER BY t.name, m.id;

-- name: ListAccountTenants :many
-- Every Tenant where the Account has a Membership of any status. Account
-- scope. Ordered, so that two that end them all lock alike.
SELECT tenant_id FROM memberships WHERE account_id = @account_id ORDER BY tenant_id;

-- name: SuspendTenant :one
-- No row when the Tenant is not active.
UPDATE tenants SET status = 'suspended', suspended_at = @now::timestamptz, purge_after = @purge_after::timestamptz, version = version + 1, updated_at = now()
WHERE id = @id AND status = 'active'
RETURNING *;

-- name: RestoreTenant :one
-- No row when it is not suspended, or its purge is due.
UPDATE tenants SET status = 'active', suspended_at = NULL, purge_after = NULL, version = version + 1, updated_at = now()
WHERE id = @id AND status = 'suspended' AND purge_after > @now::timestamptz
RETURNING *;

-- name: ListTenantsToPurge :many
SELECT id FROM tenants WHERE status = 'suspended' AND purge_after <= @now::timestamptz ORDER BY purge_after LIMIT @batch;

-- name: LockSuspendedTenant :one
SELECT * FROM tenants WHERE id = @id AND status = 'suspended' FOR UPDATE;

-- name: CountMembers :one
SELECT count(*) FROM memberships WHERE tenant_id = @tenant_id;

-- name: DeleteTenant :exec
-- With everything that references it.
DELETE FROM tenants WHERE id = @id;

-- name: InsertDeletedTenant :exec
-- What stays of a purged Tenant: its audit log needs the name, and nobody
-- else may take the slug.
INSERT INTO tenants (id, slug, name, status, suspended_at, purge_after, created_at, version)
VALUES (@id, @slug, @name, 'deleted', @suspended_at, @purge_after, @created_at, @version);

-- name: LastTenantOf :one
-- The active Tenant the Account signed in to last (account or platform scope).
SELECT l.tenant_id FROM last_used_tenants l JOIN tenants t ON t.id = l.tenant_id
WHERE l.account_id = @account_id AND t.status = 'active'
ORDER BY l.updated_at DESC LIMIT 1;

-- name: ListTenants :many
-- A page of all Tenants, by ID (platform scope).
SELECT * FROM tenants
WHERE id > @after::uuid AND (sqlc.narg(status)::tenant_status IS NULL OR status = sqlc.narg(status)::tenant_status)
ORDER BY id LIMIT @page_size;

-- name: LockTenant :one
SELECT * FROM tenants WHERE id = @id FOR NO KEY UPDATE;

-- name: HoldActiveTenant :one
-- An active Tenant stays active until the transaction ends.
SELECT id FROM tenants WHERE id = @id AND status = 'active' FOR SHARE;

-- name: UpdateTenant :one
UPDATE tenants SET slug = @slug, name = @name, version = version + 1, updated_at = now() WHERE id = @id RETURNING *;

-- name: ListTenantAdmins :many
SELECT account_id FROM memberships WHERE tenant_id = @tenant_id AND tenant_admin AND status = 'active' ORDER BY account_id;

-- name: LockTenantAdmins :many
-- As ListTenantAdmins, and none of them changes until the transaction ends.
SELECT account_id FROM memberships WHERE tenant_id = @tenant_id AND tenant_admin AND status = 'active' ORDER BY account_id FOR UPDATE;

-- name: SetTenantAdmin :exec
UPDATE memberships SET tenant_admin = @tenant_admin, version = version + 1, updated_at = now() WHERE id = @id AND tenant_id = @tenant_id;

-- name: RevokeMemberSessions :exec
-- The Member's sessions must authenticate again to enter the Tenant console.
UPDATE memberships SET sessions_revoked_at = now() WHERE id = @id AND tenant_id = @tenant_id;
