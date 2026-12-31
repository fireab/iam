-- name: InsertInvitation :one
INSERT INTO invitations (id, tenant_id, membership_id, channel, onboarding_method, identifier, profile, expires_at, invited_by)
VALUES (@id, @tenant_id, @membership_id, @channel, @onboarding_method, @identifier, @profile,
        now() + make_interval(secs => @ttl_seconds::float8), sqlc.narg(invited_by))
RETURNING *;

-- name: GetInvitationToSend :one
-- An open Invitation with what its message needs; no row once it is closed.
SELECT i.id, i.tenant_id, i.channel, i.identifier, i.expires_at, m.account_id, a.locale, t.name AS tenant_name
FROM invitations i
JOIN memberships m ON m.id = i.membership_id
JOIN accounts a ON a.id = m.account_id
JOIN tenants t ON t.id = i.tenant_id
WHERE i.id = @id AND i.tenant_id = @tenant_id AND i.status = 'pending' AND i.expires_at > now() AND t.status = 'active';

-- name: SetInvitationToken :execrows
-- A new link; the earlier one stops working.
UPDATE invitations SET token_hash = @token_hash
WHERE id = @id AND tenant_id = @tenant_id AND status = 'pending';

-- name: MarkInvitationSent :exec
UPDATE invitations SET last_sent_at = now() WHERE id = @id AND tenant_id = @tenant_id;

-- name: GetInvitationByToken :one
-- What the page of a link shows, whatever the Invitation's state. Account
-- scope: the Tenant is not known before. asks_temporary: the Account still
-- has the temporary password this Invitation came with (both were written by
-- one transaction, so at the same now()).
SELECT i.id, i.tenant_id, i.membership_id, i.identifier, i.channel, i.status, (i.expires_at <= now())::boolean AS past,
       m.account_id, m.status AS membership_status, a.status AS account_status,
       t.name AS tenant_name, t.status AS tenant_status,
       coalesce(c.name, inviter.display_name, '')::text AS inviter,
       (p.must_change IS TRUE AND p.set_at = i.created_at)::boolean AS asks_temporary
FROM invitations i
JOIN memberships m ON m.id = i.membership_id AND m.tenant_id = i.tenant_id
JOIN accounts a ON a.id = m.account_id
JOIN tenants t ON t.id = i.tenant_id
LEFT JOIN clients c ON c.id = i.invited_by
LEFT JOIN accounts inviter ON inviter.id = i.invited_by
LEFT JOIN password_credentials p ON p.account_id = m.account_id
WHERE i.token_hash = @token_hash;

-- name: GetAccountInvitationTenant :one
-- The Tenant of an Account's own Invitation (account scope).
SELECT i.tenant_id
FROM invitations i
JOIN memberships m ON m.id = i.membership_id AND m.tenant_id = i.tenant_id
JOIN tenants t ON t.id = i.tenant_id
WHERE i.id = @id AND m.account_id = @account_id AND t.status = 'active';

-- name: LockInvitedMembership :one
-- The Membership is locked first, then the Invitation (LockInvitation): the
-- order in which removing a Member takes them.
SELECT * FROM memberships m
WHERE m.tenant_id = @tenant_id AND m.id = (SELECT i.membership_id FROM invitations i WHERE i.id = @id AND i.tenant_id = @tenant_id)
FOR UPDATE;

-- name: LockInvitation :one
SELECT i.identifier, i.status, (i.status = 'pending' AND i.expires_at > now())::boolean AS open
FROM invitations i WHERE i.id = @id AND i.tenant_id = @tenant_id
FOR UPDATE;

-- name: HasVerifiedIdentifier :one
SELECT EXISTS (
  SELECT 1 FROM account_identifiers WHERE account_id = @account_id AND value_norm = @value_norm AND verified_at IS NOT NULL
)::boolean;

-- name: AcceptInvitation :exec
UPDATE invitations SET status = 'accepted', token_hash = NULL WHERE id = @id AND tenant_id = @tenant_id;

-- name: ListInvitations :many
-- Open and expired Invitations, newest first (uuid v7 IDs). expired is
-- computed: the worker marks them a little later.
SELECT i.id, i.membership_id, i.identifier, i.channel, i.onboarding_method, i.created_at, i.last_sent_at, i.expires_at,
       (i.status = 'expired' OR i.expires_at <= now())::boolean AS expired
FROM invitations i
WHERE i.tenant_id = @tenant_id AND i.status IN ('pending', 'expired')
  AND (sqlc.narg(id)::uuid IS NULL OR i.id = sqlc.narg(id))
  AND (sqlc.narg(before)::uuid IS NULL OR i.id < sqlc.narg(before))
  AND (sqlc.narg(expired)::boolean IS NULL OR (i.status = 'expired' OR i.expires_at <= now()) = sqlc.narg(expired))
ORDER BY i.id DESC
LIMIT @page_size;

-- name: ListRolesOfMemberships :many
SELECT mr.membership_id, r.id, r.name, r.client_id
FROM membership_roles mr
JOIN roles r ON r.id = mr.role_id
WHERE mr.tenant_id = @tenant_id AND mr.membership_id = ANY(@membership_ids::uuid[])
ORDER BY r.name, r.id;

-- name: ReopenInvitation :execrows
-- For sending again: a new lifetime, and no link until the message is sent.
-- No row when the day's limit is used up, or the Invitation is not open or
-- expired.
UPDATE invitations
SET status = 'pending', token_hash = NULL, expires_at = now() + make_interval(secs => @ttl_seconds::float8),
    resends = CASE WHEN resends_on = (now() AT TIME ZONE 'UTC')::date THEN resends + 1 ELSE 1 END,
    resends_on = (now() AT TIME ZONE 'UTC')::date
WHERE id = @id AND tenant_id = @tenant_id AND status IN ('pending', 'expired')
  AND CASE WHEN resends_on = (now() AT TIME ZONE 'UTC')::date THEN resends ELSE 0 END < @daily_limit::int;

-- name: ExpireInvitations :many
-- Those being answered or sent at this moment wait for the next run.
UPDATE invitations SET status = 'expired'
WHERE id IN (
  SELECT i.id FROM invitations i WHERE i.status = 'pending' AND i.expires_at <= @now::timestamptz
  ORDER BY i.expires_at LIMIT @batch FOR UPDATE SKIP LOCKED
)
RETURNING id, tenant_id;
