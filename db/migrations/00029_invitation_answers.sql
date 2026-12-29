-- +goose Up
-- Answering, sending again and expiring Invitations (docs/04 F8,
-- 123ru7v3k7e). Declining or cancelling deletes the Membership and, with it,
-- the Invitation (00027); what happened stays in the audit log.
ALTER TABLE invitations
  ADD COLUMN resends    int NOT NULL DEFAULT 0,  -- on resends_on
  ADD COLUMN resends_on date;                    -- UTC; NULL until sent again
DROP INDEX invitations_tenant;
CREATE INDEX invitations_tenant ON invitations (tenant_id, id);
CREATE INDEX invitations_expiry ON invitations (expires_at) WHERE status = 'pending';

-- +goose Down
DROP INDEX invitations_expiry;
DROP INDEX invitations_tenant;
CREATE INDEX invitations_tenant ON invitations (tenant_id);
ALTER TABLE invitations DROP COLUMN resends, DROP COLUMN resends_on;
