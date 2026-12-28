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
