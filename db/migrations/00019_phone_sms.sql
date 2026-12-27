-- +goose Up
-- Phone Identifiers and SMS codes (123ru7v3cht; docs/05 §2.1 and §2.6,
-- docs/08 §2 and §5).

-- Phone Identifiers are stored in E.164. The app normalises them; the
-- database refuses anything that escaped it, as for emails.
ALTER TABLE account_identifiers
  ADD CONSTRAINT account_identifiers_phone_e164 CHECK (kind <> 'phone' OR value_norm ~ '^\+[1-9][0-9]{6,14}$');

-- SMS as a second factor: the Account's verified phone it goes to. Global,
-- like the other credentials (ADR 0002).
CREATE TABLE sms_factor (
  account_id    uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  identifier_id uuid NOT NULL REFERENCES account_identifiers(id) ON DELETE CASCADE,
  enabled_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sms_factor_identifier ON sms_factor (identifier_id);

-- The Identifier kind the session signed in with (Step-up rule 5). Until
-- now only an email could sign in.
ALTER TABLE iam_sessions ADD COLUMN login_kind identifier_kind NOT NULL DEFAULT 'email';

-- SMS sent per Tenant and UTC day, for policy sms.daily_budget. Kept in
-- PostgreSQL, not Redis: losing the count would lift the budget.
CREATE TABLE sms_usage (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  day       date NOT NULL,
  sent      int  NOT NULL CHECK (sent > 0),
  PRIMARY KEY (tenant_id, day)
);
ALTER TABLE sms_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms_usage FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sms_usage
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- A Tenant's own message texts. The platform defaults are files in the
-- binary (internal/notify/templates), so every row belongs to a Tenant.
CREATE TABLE notification_templates (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind       text NOT NULL,
  channel    text NOT NULL CHECK (channel IN ('email', 'sms')),
  locale     text NOT NULL,
  subject    text,                        -- email only
  body       text NOT NULL CHECK (length(body) BETWEEN 1 AND 10000),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT notification_templates_unique UNIQUE (tenant_id, kind, channel, locale),
  CONSTRAINT notification_templates_subject CHECK ((channel = 'email') = (subject IS NOT NULL))
);
ALTER TABLE notification_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON notification_templates
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- +goose Down
DROP TABLE notification_templates;
DROP TABLE sms_usage;
ALTER TABLE iam_sessions DROP COLUMN login_kind;
DROP TABLE sms_factor;
ALTER TABLE account_identifiers DROP CONSTRAINT account_identifiers_phone_e164;
