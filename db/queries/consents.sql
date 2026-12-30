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

-- name: ListOwnConsents :many
-- What the account portal shows: the Account's Consents to Third-party
-- Clients. One given before a Client became First-party is left out: it is
-- not asked for any more, so withdrawing it would not keep the Client out.
-- Account scope.
SELECT co.client_id, c.client_id AS client_ref, c.name AS client_name,
       co.tenant_id, t.slug AS tenant_slug, t.name AS tenant_name, co.scopes, co.granted_at
FROM consents co
JOIN clients c ON c.id = co.client_id
JOIN tenants t ON t.id = co.tenant_id
WHERE co.account_id = @account_id AND NOT c.first_party AND t.status <> 'deleted'
ORDER BY c.name, t.name, co.client_id, co.tenant_id;
