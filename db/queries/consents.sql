-- name: GetConsent :one
SELECT scopes FROM consents
WHERE account_id = @account_id AND client_id = @client_id AND tenant_id = @tenant_id;

-- name: HoldConsent :one
-- As GetConsent, and keeps a withdrawal waiting until the transaction ends,
-- so it sees (and revokes) the Grant made in it.
SELECT scopes FROM consents
WHERE account_id = @account_id AND client_id = @client_id AND tenant_id = @tenant_id
FOR SHARE;

-- name: AddConsent :one
-- Adds the scopes to those the Account agreed to before.
INSERT INTO consents (account_id, client_id, tenant_id, scopes)
VALUES (@account_id, @client_id, @tenant_id, @scopes)
ON CONFLICT ON CONSTRAINT consents_pkey DO UPDATE
SET scopes = ARRAY(SELECT DISTINCT s FROM unnest(consents.scopes || EXCLUDED.scopes) AS s ORDER BY s), granted_at = now()
RETURNING scopes;

-- name: DeleteConsent :one
DELETE FROM consents
WHERE account_id = @account_id AND client_id = @client_id AND tenant_id = @tenant_id
RETURNING scopes;
