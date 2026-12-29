-- name: InsertAttributeDef :execrows
-- No row when the Tenant has a definition with that key.
INSERT INTO tenant_attribute_defs (id, tenant_id, key, type, enum_values, required, user_editable)
VALUES (@id, @tenant_id, @key, @type, sqlc.narg(enum_values)::text[], @required, @user_editable)
ON CONFLICT ON CONSTRAINT tenant_attribute_defs_tenant_key DO NOTHING;

-- name: ListAttributeDefs :many
SELECT * FROM tenant_attribute_defs WHERE tenant_id = @tenant_id ORDER BY key;

-- name: HoldAttributeDefs :many
-- For writing values: until they are committed, no definition they were
-- checked against can change or go away. Take it before the Tenant's audit
-- chain (any audited step): definition changes lock in that order.
SELECT * FROM tenant_attribute_defs WHERE tenant_id = @tenant_id ORDER BY key FOR SHARE;

-- name: LockAttributeDef :one
-- For changing a definition: waits for value writes that hold it.
SELECT * FROM tenant_attribute_defs WHERE tenant_id = @tenant_id AND key = @key FOR UPDATE;

-- name: ListAttributeDefsPage :many
-- A page of definitions by ID, or one of them.
SELECT * FROM tenant_attribute_defs
WHERE tenant_id = @tenant_id AND id > @after::uuid AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id)::uuid)
ORDER BY id LIMIT @page_size;

-- name: LockAttributeDefByID :one
SELECT * FROM tenant_attribute_defs WHERE tenant_id = @tenant_id AND id = @id FOR UPDATE;

-- name: UpdateAttributeDef :exec
UPDATE tenant_attribute_defs
SET type = @type, enum_values = sqlc.narg(enum_values)::text[], required = @required, user_editable = @user_editable,
    version = version + 1, updated_at = now()
WHERE id = @id AND tenant_id = @tenant_id;

-- name: DeleteAttributeDef :exec
DELETE FROM tenant_attribute_defs WHERE id = @id AND tenant_id = @tenant_id;

-- name: AttributeInUse :one
-- Whether a Membership of the Tenant has a value for the key.
SELECT EXISTS (SELECT 1 FROM memberships WHERE tenant_id = @tenant_id AND jsonb_exists(attributes, @key::text));

-- name: AttributeValueInUse :one
-- Whether a Membership of the Tenant has one of these values for the key.
SELECT EXISTS (SELECT 1 FROM memberships WHERE tenant_id = @tenant_id AND attributes ->> @key::text = ANY(@vals::text[]));

-- name: LockMembershipByID :one
SELECT * FROM memberships WHERE id = @id AND tenant_id = @tenant_id FOR UPDATE;

-- name: LockActiveMembership :one
-- The Account's active Membership in an active Tenant.
SELECT * FROM memberships m
WHERE m.tenant_id = @tenant_id AND m.account_id = @account_id AND m.status = 'active'
  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = m.tenant_id AND t.status = 'active')
FOR UPDATE;

-- name: SetMembershipAttributes :one
UPDATE memberships SET attributes = @attributes, version = version + 1, updated_at = now()
WHERE id = @id AND tenant_id = @tenant_id
RETURNING *;
