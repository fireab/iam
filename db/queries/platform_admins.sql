-- name: GetPlatformAdmin :one
SELECT * FROM platform_admins WHERE account_id = @account_id;

-- name: ListPlatformAdmins :many
SELECT * FROM platform_admins WHERE account_id > @after::uuid ORDER BY account_id LIMIT @page_size;

-- name: InsertPlatformAdmin :one
-- No row when the Account is one already.
INSERT INTO platform_admins (account_id, granted_by) VALUES (@account_id, sqlc.narg(granted_by))
ON CONFLICT (account_id) DO NOTHING
RETURNING *;

-- name: DeletePlatformAdmin :execrows
DELETE FROM platform_admins WHERE account_id = @account_id;

-- name: DeleteOtherPlatformAdmins :many
DELETE FROM platform_admins WHERE account_id <> @keep RETURNING account_id;
