-- name: InsertAsset :one
INSERT INTO assets (id, tenant_id, content_type, bytes) VALUES (@id, @tenant_id, @content_type, @bytes)
RETURNING created_at;

-- name: AssetExists :one
SELECT EXISTS (SELECT 1 FROM assets WHERE id = @id AND tenant_id = @tenant_id);

-- name: GetAsset :one
SELECT content_type, bytes FROM assets WHERE id = @id AND tenant_id = @tenant_id;
