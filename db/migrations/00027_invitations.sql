-- +goose Up
-- Invitations (docs/05 §2.2, docs/04 F7 and F8, 123ru7v3k7d): a pending
-- offer of a Membership. Creating one queues the message; the worker makes
-- the link's token as it sends, so only its hash is ever stored.
CREATE TYPE invitation_status AS ENUM ('pending', 'accepted', 'declined', 'expired', 'revoked');

CREATE TABLE invitations (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  membership_id     uuid NOT NULL,
  token_hash        bytea UNIQUE,              -- SHA-256; NULL until first sent, new at every send
  channel           text NOT NULL,
  onboarding_method text NOT NULL,
  -- What the request gave. The Tenant is shown this, never what the Account
  -- has: that would tell whether it existed before (docs/07 §3).
  identifier        text NOT NULL,             -- normalised; the message goes here
  profile           jsonb NOT NULL DEFAULT '{}',
  status            invitation_status NOT NULL DEFAULT 'pending',
  expires_at        timestamptz NOT NULL,
  last_sent_at      timestamptz,
  invited_by        uuid,                      -- Account or Client
  created_at        timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT invitations_membership FOREIGN KEY (membership_id, tenant_id) REFERENCES memberships (id, tenant_id) ON DELETE CASCADE,
  CONSTRAINT invitations_method CHECK (
    (channel = 'email' AND onboarding_method IN ('email_link', 'temp_password'))
    OR (channel = 'sms' AND onboarding_method IN ('sms_code', 'temp_password'))),
  CONSTRAINT invitations_profile_object CHECK (jsonb_typeof(profile) = 'object')
);
CREATE INDEX invitations_tenant ON invitations (tenant_id);
CREATE INDEX invitations_membership_id ON invitations (membership_id);
CREATE UNIQUE INDEX invitations_one_pending ON invitations (membership_id) WHERE status = 'pending';

ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invitations
  USING (public.tenant_visible(tenant_id)) WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE invitations;
DROP TYPE invitation_status;
