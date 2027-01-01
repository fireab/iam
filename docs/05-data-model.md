# 05: Data Model

PostgreSQL 16+ is the single source of truth. Redis holds disposable state only.

**Conventions**
- Primary keys are `uuid` **v7** (time-ordered), generated in the app. The API exposes them with type prefixes (`acc_`, `ten_`, `mem_`, `cli_`, `ses_`, `grt_`...).
- `created_at` / `updated_at` are `timestamptz`. Rows that need soft states use a `status` enum, not an `is_deleted` flag.
- Secrets are never stored in plain text: passwords use **argon2id**; refresh tokens, codes and client secrets use **SHA-256**; TOTP seeds, signing keys and webhook secrets are **envelope-encrypted** (`bytea` ciphertext + `key_version`).
- Every table scoped to a Tenant has `tenant_id NOT NULL` and **row-level security**.
- Migrations: `goose`. Queries: `sqlc`. The driver is `pgx`.

## 1. Entity-relationship diagram

```mermaid
erDiagram
  ACCOUNT ||--o{ ACCOUNT_IDENTIFIER : has
  ACCOUNT ||--o| PASSWORD_CREDENTIAL : has
  ACCOUNT ||--o{ TOTP_CREDENTIAL : has
  ACCOUNT ||--o{ WEBAUTHN_CREDENTIAL : has
  ACCOUNT ||--o{ RECOVERY_CODE : has
  ACCOUNT ||--o| PLATFORM_ADMIN : "may be"
  ACCOUNT ||--o{ MEMBERSHIP : has
  TENANT ||--o{ MEMBERSHIP : has
  MEMBERSHIP ||--o{ MEMBERSHIP_ROLE : has
  ROLE ||--o{ MEMBERSHIP_ROLE : "assigned via"
  TENANT ||--o{ INVITATION : issues
  ACCOUNT ||--o{ INVITATION : receives
  TENANT ||--o{ TENANT_ATTRIBUTE_DEF : defines
  TENANT ||--|| TENANT_POLICY : has
  TENANT ||--o{ CLIENT : "owns (Tenant Client)"
  CLIENT ||--o{ CLIENT_REDIRECT_URI : has
  CLIENT ||--o{ CLIENT_SECRET : has
  CLIENT ||--o{ CLIENT_JWK : has
  CLIENT ||--o{ PERMISSION : declares
  CLIENT ||--o{ ROLE : declares
  ROLE ||--o{ ROLE_PERMISSION : bundles
  PERMISSION ||--o{ ROLE_PERMISSION : in
  TENANT ||--o{ TENANT_CLIENT_ENABLEMENT : enables
  CLIENT ||--o{ TENANT_CLIENT_ENABLEMENT : "enabled in"
  CLIENT ||--o{ CLIENT_POLICY : has
  CLIENT ||--o{ CLAIM_MAPPING : has
  ACCOUNT ||--o{ IAM_SESSION : has
  IAM_SESSION ||--o{ GRANT : holds
  CLIENT ||--o{ GRANT : for
  TENANT ||--o{ GRANT : in
  GRANT ||--o{ REFRESH_TOKEN : "family of"
  ACCOUNT ||--o{ CONSENT : gives
  CLIENT ||--o{ CONSENT : receives
  TENANT ||--o{ WEBHOOK_ENDPOINT : has
  WEBHOOK_ENDPOINT ||--o{ WEBHOOK_DELIVERY : gets
  OUTBOX_EVENT ||--o{ WEBHOOK_DELIVERY : fans-out
  TENANT ||--o{ AUDIT_EVENT : "scoped (nullable)"
  SIGNING_KEY }o--|| PLATFORM : "used by"
```

## 2. Schema (DDL)

### 2.1 Identity (global, no tenant RLS)

```sql
CREATE TYPE account_status AS ENUM ('pending','active','disabled','pending_deletion');

CREATE TABLE accounts (
  id              uuid PRIMARY KEY,
  status          account_status NOT NULL DEFAULT 'pending',
  display_name    text,
  given_name      text,
  family_name     text,
  locale          text NOT NULL DEFAULT '',     -- en | am; '' : not chosen (docs/09)
  picture_url     text,
  last_login_at   timestamptz,
  deletion_requested_at timestamptz,
  orphan_warned_at timestamptz,                 -- told that it will be purged (F15)
  disabled_reason text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  version         bigint NOT NULL DEFAULT 1     -- the ETag of /me
);

CREATE TYPE identifier_kind AS ENUM ('email','phone','username');

CREATE TABLE account_identifiers (
  id           uuid PRIMARY KEY,
  account_id   uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  kind         identifier_kind NOT NULL,
  value_norm   text NOT NULL,          -- lowercased email / E.164 phone / lowercased username
  verified_at  timestamptz,
  is_primary   boolean NOT NULL DEFAULT false,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (kind, value_norm),           -- globally unique
  CHECK (kind <> 'phone' OR value_norm ~ '^\+[1-9][0-9]{6,14}$'),
  CHECK (kind <> 'username' OR value_norm ~ '^[a-z][a-z0-9._-]{2,31}$')  -- never looks like an email or a phone
);
CREATE INDEX ON account_identifiers (account_id);
CREATE UNIQUE INDEX ON account_identifiers (account_id) WHERE kind = 'username';  -- at most one

CREATE TABLE password_credentials (
  account_id      uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  hash            text NOT NULL,        -- argon2id PHC string
  length_at_set   int  NOT NULL,        -- for Step-up when policy minimum increases
  must_change     boolean NOT NULL DEFAULT false,   -- temp password
  mfa_pending     boolean NOT NULL DEFAULT false,   -- set by a password reset until a second factor is passed (F12)
  set_at          timestamptz NOT NULL DEFAULT now(),
  CHECK (hash LIKE '$argon2id$%'),
  CHECK (length_at_set > 0)
);

CREATE TABLE totp_credentials (
  id            uuid PRIMARY KEY,
  account_id    uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  secret_enc    bytea NOT NULL,
  key_version   int   NOT NULL,
  label         text,
  last_used_step bigint,               -- block replay within window
  confirmed_at  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE webauthn_credentials (
  id               uuid PRIMARY KEY,
  account_id       uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  credential_id    bytea NOT NULL UNIQUE,
  public_key       bytea NOT NULL,
  sign_count       bigint NOT NULL DEFAULT 0, -- the highest seen
  aaguid           uuid,
  transports       text[] NOT NULL DEFAULT '{}',
  backup_eligible  boolean NOT NULL,          -- synced (amr swk) or device-bound (hwk)
  user_verified    boolean NOT NULL DEFAULT false, -- 00035: has asked for a PIN, fingerprint or face
  label            text,
  last_used_at     timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE recovery_codes (
  id          uuid PRIMARY KEY,
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code_hash   bytea NOT NULL,                 -- HMAC-SHA256, key derived (HKDF) from master key version key_version
  key_version int   NOT NULL,
  used_at     timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sms_factor (
  account_id    uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  identifier_id uuid NOT NULL REFERENCES account_identifiers(id) ON DELETE CASCADE,
  enabled_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE platform_admins (                 -- 00035, 123ru7v3che
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  granted_by  uuid,                          -- NULL: the first one; the reason is in the audit log
  granted_at  timestamptz NOT NULL DEFAULT now()
);

-- v2 ready: inbound federation
CREATE TABLE linked_identities (
  id           uuid PRIMARY KEY,
  account_id   uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  provider_id  uuid NOT NULL,
  subject      text NOT NULL,
  UNIQUE (provider_id, subject)
);
```

### 2.2 Tenancy

```sql
CREATE TYPE tenant_status AS ENUM ('active','suspended','deleted');

CREATE TABLE tenants (
  id            uuid PRIMARY KEY,
  slug          citext NOT NULL UNIQUE      -- used in ?tenant= and URLs
                CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
  name          text NOT NULL,
  status        tenant_status NOT NULL DEFAULT 'active',
  suspended_at  timestamptz,
  purge_after   timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  version       bigint NOT NULL DEFAULT 1    -- 00035: the ETag
);

-- RLS on tenants keys on id: a tenant-scoped transaction sees only its Tenant.

CREATE TABLE tenant_policies (            -- one row per Tenant, written with it
  tenant_id   uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  version     int   NOT NULL DEFAULT 1,
  policy      jsonb NOT NULL DEFAULT '{}' -- schema in 06-policy.md (M3); validated in app
              CHECK (jsonb_typeof(policy) = 'object'),
  updated_by  uuid,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TYPE membership_status AS ENUM ('pending','active','suspended');

CREATE TABLE memberships (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  status      membership_status NOT NULL DEFAULT 'pending',
  attributes  jsonb NOT NULL DEFAULT '{}',   -- Tenant Attribute values, validated against defs
  added_by    uuid,                          -- account or client id
  added_via   text NOT NULL                  -- 'invitation' | 'api' | 'platform_admin' | 'seed' | 'migration'
              CHECK (added_via IN ('invitation','api','platform_admin','seed','migration')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  version     bigint NOT NULL DEFAULT 1,     -- 00030: the ETag; grows with status, attributes and Roles
  tenant_admin boolean NOT NULL DEFAULT false, -- 00035: a Tenant Admin (docs/04 F14)
  sessions_revoked_at timestamptz,                 -- 00036: sessions older than this re-authenticate for the Tenant console (docs/04 F10)
  CONSTRAINT memberships_tenant_account UNIQUE (tenant_id, account_id),
  CONSTRAINT memberships_id_tenant UNIQUE (id, tenant_id)   -- 00022, for membership_roles
);
CREATE INDEX memberships_account ON memberships (account_id);
CREATE INDEX memberships_attr_gin ON memberships USING gin (attributes jsonb_path_ops);

CREATE TYPE attr_type AS ENUM ('string','number','bool','enum','date');

CREATE TABLE tenant_attribute_defs (            -- 00023, 123ru7v3cjf
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key           text NOT NULL,              -- e.g. employee_id; never changes
  type          attr_type NOT NULL,
  enum_values   text[],                     -- for enum only: CHECK ((type = 'enum') = (enum_values IS NOT NULL))
  required      boolean NOT NULL DEFAULT false,
  user_editable boolean NOT NULL DEFAULT false,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  version       bigint NOT NULL DEFAULT 1,  -- 00031: the ETag
  UNIQUE (tenant_id, key)
);
-- RLS: tenant_isolation. Code: internal/tenancy/attributes.go.
-- Values (memberships.attributes) are checked on every write: a defined key,
-- the definition's type; strings of 1-256 characters (no value is no key, not
-- an empty string), numbers in plain decimals (at most 40 characters), dates
-- YYYY-MM-DD, enums of at most 100 values. A write holds the
-- definitions (FOR SHARE) until it commits, so a definition never changes
-- under a value.
-- required: when a Membership is created, and the value cannot be removed
-- later. Members from before the definition keep going without one.
-- user_editable: the Member may change it, on an active Membership in an
-- active Tenant.
-- Changing a definition while Members have values: refused if a stored value
-- would no longer fit (another type, a removed enum value in use), and so is
-- deleting one. Remove or change the values first.
-- Audited: attribute.defined, attribute.changed, attribute.deleted (not
-- webhooks); membership.invited or membership.created lists the keys set, membership.updated (also a
-- webhook) the changed keys: never the values, which are personal data.

CREATE TYPE invitation_status AS ENUM ('pending','accepted','declined','expired','revoked');

CREATE TABLE invitations (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  membership_id  uuid NOT NULL,            -- FK (membership_id, tenant_id) → memberships
  token_hash     bytea UNIQUE,             -- SHA-256; NULL until sent, new at every send
  channel        text NOT NULL,            -- 'email' | 'sms'
  onboarding_method text NOT NULL,         -- email_link | sms_code | temp_password; fits the channel (CHECK)
  identifier     text NOT NULL,            -- as the request gave it, normalised; the message goes here
  profile        jsonb NOT NULL DEFAULT '{}', -- as the request gave it: what the Tenant sees until acceptance
  status         invitation_status NOT NULL DEFAULT 'pending',
  expires_at     timestamptz NOT NULL,
  last_sent_at   timestamptz,
  invited_by     uuid,                     -- Account or Client
  resends        int NOT NULL DEFAULT 0,   -- on resends_on (00029), against onboarding.resend_limit_per_day
  resends_on     date,                     -- UTC
  created_at     timestamptz NOT NULL DEFAULT now()
);
-- One open Invitation per Membership: UNIQUE (membership_id) WHERE status = 'pending'.
-- Declining or cancelling deletes the Membership and so this row: 'declined' and
-- 'revoked' are not stored, the audit log has them. Accepting clears token_hash.
```

### 2.3 Clients, Roles, Permissions, Claims

```sql
CREATE TYPE client_type  AS ENUM ('public','confidential','service');
CREATE TYPE client_owner AS ENUM ('platform','tenant');

CREATE TABLE clients (
  id                   uuid PRIMARY KEY,
  client_id            text NOT NULL UNIQUE,      -- public identifier used in OAuth
  version              bigint NOT NULL DEFAULT 1, -- bumped on every change; part of the Redis cache key cli:{client_id}:{version}
  owner                client_owner NOT NULL,
  owner_tenant_id      uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- NULL for platform
  type                 client_type NOT NULL,
  name                 text NOT NULL,
  first_party          boolean NOT NULL DEFAULT false,   -- only Platform Admin may set
  development          boolean NOT NULL DEFAULT false,   -- may register http://localhost / 127.0.0.1 / [::1] redirect URIs
  pkce_optional        boolean NOT NULL DEFAULT false,   -- confidential only (CHECK): may omit PKCE, ADR 0007
  token_endpoint_auth  text NOT NULL,           -- none | private_key_jwt | client_secret_basic | client_secret_post
  backchannel_logout_uri text,
  post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
  audience             text,                    -- for APIs: identifier used as aud
  introspection_enabled boolean NOT NULL DEFAULT false,
  allowed_scopes       text[] NOT NULL DEFAULT '{}',
  enabled              boolean NOT NULL DEFAULT true,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  CHECK ((owner = 'platform') = (owner_tenant_id IS NULL)),
  CHECK (type <> 'service' OR owner = 'tenant'),
  CHECK (client_id ~ '^[A-Za-z0-9._-]{3,64}$'),
  CHECK ((type = 'public' AND token_endpoint_auth = 'none') OR
         (type <> 'public' AND token_endpoint_auth IN ('private_key_jwt','client_secret_basic','client_secret_post')))
);
-- Triggers: any UPDATE of clients sets version = old + 1; inserting,
-- changing or deleting client_redirect_uris / client_jwks rows touches the
-- parent Client, so its version bumps too.

CREATE TABLE client_redirect_uris (
  client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  uri        text NOT NULL,                     -- exact match
  PRIMARY KEY (client_id, uri)
);

CREATE TABLE client_secrets (
  id          uuid PRIMARY KEY,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  secret_hash bytea NOT NULL,
  expires_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE client_jwks (                    -- public keys for private_key_jwt
  id          uuid PRIMARY KEY,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  kid         text NOT NULL,
  jwk         jsonb NOT NULL,
  UNIQUE (client_id, kid)
);

-- Platform Client enabled per Tenant
CREATE TABLE tenant_client_enablements (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  enabled     boolean NOT NULL DEFAULT true,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  version     bigint NOT NULL DEFAULT 1,    -- 00031: the ETag; without a row it is 0
  CONSTRAINT tenant_client_enablements_pkey PRIMARY KEY (tenant_id, client_id)
);
CREATE INDEX tenant_client_enablements_client ON tenant_client_enablements (client_id);

-- The Tenant an Account last signed in to with a Client (Active Tenant
-- resolution step 3, docs/03 §5). Written by logins only, never refreshes.
CREATE TABLE last_used_tenants (
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, client_id)
);

-- Service Client allowed Management API scopes & onboarding subset (00026,
-- 123ru7v3k7b). CHECKs hold the known tenant scopes (never platform:*) and
-- Onboarding Methods; a trigger holds it to a Service Client and that Client's
-- own Tenant. A change bumps the Client's version. clients_service on clients:
-- a Service Client has nothing of a Client that signs Accounts in.
CREATE TABLE service_client_settings (
  client_id          uuid PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  api_scopes         text[] NOT NULL,
  onboarding_methods text[]              -- NULL = inherit tenant's allowed methods
);

CREATE TABLE permissions (                    -- 00022, 123ru7v3cje
  id          uuid PRIMARY KEY,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,  -- the API that declares it
  tenant_id   uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- the Client's owner; NULL = Platform Client
  name        text NOT NULL,              -- inventory:write
  description text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (client_id, name),
  UNIQUE (id, client_id)
);

CREATE TABLE roles (                          -- 00022
  id          uuid PRIMARY KEY,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id   uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- as in permissions: NULL = defined by the Platform
  name        text NOT NULL,
  description text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (client_id, name),
  UNIQUE (id, client_id)
);

CREATE TABLE role_permissions (               -- 00022
  role_id        uuid NOT NULL,
  permission_id  uuid NOT NULL,
  client_id      uuid NOT NULL,               -- in both foreign keys: a Role holds its own Client's Permissions only
  tenant_id      uuid REFERENCES tenants(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id),
  FOREIGN KEY (role_id, client_id) REFERENCES roles (id, client_id) ON DELETE CASCADE,
  FOREIGN KEY (permission_id, client_id) REFERENCES permissions (id, client_id) ON DELETE CASCADE
);

CREATE TABLE membership_roles (               -- 00022
  membership_id uuid NOT NULL,
  role_id       uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  tenant_id     uuid NOT NULL,               -- the Membership's, held by the foreign key
  assigned_by   uuid,
  assigned_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (membership_id, role_id),
  FOREIGN KEY (membership_id, tenant_id) REFERENCES memberships (id, tenant_id) ON DELETE CASCADE
);
-- RLS: tenant_isolation on all four, plus the SELECT-only policy for the rows
-- without a Tenant on the first three, as on client_policies below: a Tenant
-- reads and assigns a Platform Client's Roles but cannot write them.
-- Trigger client_owned_guard (first three): tenant_id is the Client's owner,
-- so a Tenant cannot add a Role to a Platform Client under its own ID, and a
-- row never moves to another Client.
-- Trigger membership_roles_guard: the Role is the Membership's own Tenant's
-- or a Platform Client's.
-- Code: internal/clients/roles.go. Permission names are resource:action, Role
-- names have no colon. Audited: permission.declared, permission.updated,
-- permission.deleted, role.defined, role.updated; role.assigned,
-- role.unassigned and role.deleted also go to the outbox (webhooks).
-- Assigning or unassigning twice changes nothing. Removing a Member drops the
-- assignments: membership.removed lists them in the audit log
-- (roles_unassigned). Permissions and Roles have a version (00031, the ETag);
-- a Role's grows when it loses a deleted Permission, and a Membership's when
-- a Role it has is deleted.

-- Client Policy: per client, optionally per tenant (for Platform Clients)
CREATE TABLE client_policies (                -- 00015, 123ru7v3chh
  client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id  uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- NULL: every Tenant (Platform Clients only)
  version    int NOT NULL DEFAULT 1,          -- only grows: rows are cleared, never deleted
  policy     jsonb NOT NULL DEFAULT '{}',     -- schema in 06-policy.md; validated in app
  updated_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (client_id, tenant_id)
);
-- RLS: tenant_isolation as everywhere, plus a SELECT-only policy letting a
-- Tenant's scope read the rows without a Tenant (written in platform scope
-- only). Trigger client_policies_guard: a Tenant Client's rows name its
-- own Tenant.

CREATE TYPE claim_source AS ENUM ('profile','attribute','roles','permissions','static');

CREATE TABLE claim_mappings (                 -- 00024, 123ru7v3cjg
  id           uuid PRIMARY KEY,
  client_id    uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id    uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- NULL: every Tenant (Platform Clients only)
  claim_name   text NOT NULL,             -- e.g. employee_id
  source       claim_source NOT NULL,
  source_key   text,                      -- the attribute key or profile field; only for those sources (CHECK)
  static_value jsonb,                     -- only for static (CHECK)
  required_scope text NOT NULL,           -- gate
  in_id_token     boolean NOT NULL DEFAULT false,
  in_access_token boolean NOT NULL DEFAULT true,
  in_userinfo     boolean NOT NULL DEFAULT true,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (client_id, tenant_id, claim_name)
);
-- RLS and trigger claim_mappings_guard: as client_policies.
-- Code: internal/clients/mappings.go (definition),
-- internal/oidcprovider/claims.go (values). Audited: claim_mapping.set,
-- claim_mapping.removed.
```

Rules for a mapping, checked when it is set:

- Reserved claim names are rejected, in any letter case: `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `tenant_id`, `tenant`, `acr`, `amr`, `auth_time`, `sid`, `scope`, `client_id`, `azp`, `nonce`, `at_hash`, `c_hash`, `s_hash`, `act`, `may_act`, `cnf`, `events`, `active`, `token_type`, `typ`, `_claim_names`, `_claim_sources`. Building a token leaves them out as well, so no row can replace `tenant_id`.
- The standard claims `name`, `given_name`, `family_name`, `locale`, `picture`, `updated_at`, `email`, `email_verified`, `phone_number`, `phone_number_verified`, `roles` and `permissions` can only come from their own source. Otherwise a Tenant could put its own text into an `email` or `permissions` claim that a Platform Client trusts.
- A Global Profile field keeps its standard scope (`profile`, `email` or `phone`) under any claim name: the profile belongs to the Account, not to the Tenant that sets the mapping.
- The other standard claims of OIDC Core §5.1 (`preferred_username`, `nickname`, `middle_name`, `profile`, `website`, `gender`, `birthdate`, `zoneinfo`, `address`) cannot be mapped: the IAM has no value for them.
- `required_scope` is one of the IAM's own scopes or a Permission the Client declares.
- A static value is JSON of at most 1024 bytes, not `null`, with numbers in plain decimals (at most 40 characters).

A Tenant's own mapping of a claim replaces the one for every Tenant completely, scope and places included; one that goes nowhere takes the mapped claim away in that Tenant. Claims a standard scope gives by itself (`roles`, `permissions`, the Global Profile in userinfo) are not affected. An attribute the Tenant does not define, or the Member has no value for, gives no claim. A `user_editable` attribute is what the Member says about themselves: an application must not base access on it. A Platform Client must treat every mapped claim as that Tenant's word, valid for that `tenant_id` only.

### 2.4 Sessions, Grants, tokens, Consent

```sql
CREATE TYPE session_status AS ENUM ('active','revoked','expired');

CREATE TABLE iam_sessions (
  id              uuid PRIMARY KEY,
  token_hash      bytea NOT NULL UNIQUE,      -- SHA-256 of the __Host-iam_session cookie token
  account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  status          session_status NOT NULL DEFAULT 'active',
  auth_time       timestamptz NOT NULL,
  amr             text[] NOT NULL,
  acr             text NOT NULL,
  verified_identifiers uuid[] NOT NULL DEFAULT '{}',   -- verified during this session (Step-up)
  login_kind      identifier_kind NOT NULL DEFAULT 'email',   -- the Identifier kind signed in with (Step-up rule 5)
  user_agent      text,
  ip              inet,
  device_label    text,                       -- "Firefox on Linux", from the User-Agent
  last_seen_at    timestamptz NOT NULL DEFAULT now(),  -- last use: entering a Tenant, a factor, a re-authentication
  idle_timeout_s  integer NOT NULL DEFAULT 1800,       -- sliding idle window: the loosest Policy served (docs/06 §4)
  absolute_s      integer NOT NULL DEFAULT 43200,      -- absolute lifetime from auth_time: the loosest Policy served
  idle_expires_at timestamptz NOT NULL,       -- now + idle_timeout_s at each use, never past expires_at
  expires_at      timestamptz NOT NULL,       -- auth_time + absolute_s; only grows
  revoked_at      timestamptz,
  revoked_reason  text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  platform_reason text                        -- 00035: a session of the Platform console, and why it was opened
                  CHECK (char_length(platform_reason) BETWEEN 1 AND 500)
);
CREATE INDEX ON iam_sessions (account_id, last_seen_at DESC) WHERE status = 'active';  -- device list

CREATE TABLE grants (
  id           uuid PRIMARY KEY,
  session_id   uuid NOT NULL REFERENCES iam_sessions(id) ON DELETE CASCADE,
  account_id   uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  client_id    uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scopes       text[] NOT NULL,
  status       session_status NOT NULL DEFAULT 'active',
  expires_at   timestamptz NOT NULL,
  revoked_at   timestamptz,
  revoked_reason text,
  renewed_at   timestamptz,             -- last renewed after a revocation: older access tokens stay cut off
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (session_id, client_id, tenant_id)
);
CREATE INDEX ON grants (tenant_id, account_id) WHERE status = 'active';

CREATE TABLE refresh_tokens (
  id          uuid PRIMARY KEY,
  grant_id    uuid NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  tenant_id   uuid NOT NULL,
  token_hash  bytea NOT NULL UNIQUE,
  parent_id   uuid,                         -- previous token in the rotation chain
  used_at     timestamptz,
  revoked_at  timestamptz,                  -- set for the whole family on reuse (F5)
  expires_at  timestamptz NOT NULL,
  idle_expires_at timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
-- grants and refresh_tokens have tenant RLS (§3). A refresh token is
-- rt1.<base64url tenant id>.<base64url 256-bit secret>; the Tenant part lets
-- a refresh find its row under RLS; only the SHA-256 of the whole value is
-- stored. Expiry: 30 d for the family, 7 d idle per token.

CREATE TABLE consents (
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scopes      text[] NOT NULL,              -- every scope agreed to so far
  granted_at  timestamptz NOT NULL DEFAULT now(),  -- the last time
  PRIMARY KEY (account_id, client_id, tenant_id)
);
-- Third-party Clients only (docs/03 §6). Tenant RLS (§3). Withdrawing deletes
-- the row; the history is in the audit log.

-- private_key_jwt replay protection, per Client (one Client cannot burn
-- another's jti values); purged hourly once expired
CREATE TABLE used_client_assertions (
  client_id  text NOT NULL,
  jti        text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (client_id, jti)
);
```

> IAM Sessions are kept in PostgreSQL, because the device list, session limits and Grants need them to be durable. Redis caches them for fast lookup. Losing Redis does **not** log anyone out; it only drops in-flight auth requests and codes.

### 2.5 Keys

```sql
CREATE TYPE key_status AS ENUM ('next','active','retired','revoked');

CREATE TABLE signing_keys (
  id            uuid PRIMARY KEY,
  kid           text NOT NULL UNIQUE,
  alg           text NOT NULL,              -- ES256 | RS256
  public_jwk    jsonb NOT NULL,
  private_enc   bytea NOT NULL,             -- envelope-encrypted with master key
  master_key_version int NOT NULL,
  status        key_status NOT NULL,
  activated_at  timestamptz,
  retired_at    timestamptz,               -- stays in JWKS until retired_at + max token TTL
  created_at    timestamptz NOT NULL DEFAULT now()
);
```

### 2.6 Audit, events, webhooks, notifications

```sql
CREATE TABLE audit_events (
  id           uuid NOT NULL,
  occurred_at  timestamptz NOT NULL DEFAULT now(),
  chain_key    text NOT NULL,              -- tenant_id or 'platform' or 'account:<id>'
  seq          bigint NOT NULL,            -- per chain
  tenant_id    uuid,                       -- NULL = platform / account-level event
  actor_type   text NOT NULL,              -- account | platform_admin | service_client | system
  actor_id     uuid,
  action       text NOT NULL,              -- e.g. membership.created
  target_type  text,
  target_id    uuid,
  subject_account_id uuid,                 -- whose data (for user-visible activity + scrub)
  result       text NOT NULL,              -- success | failure
  reason       text,                       -- mandatory for platform_admin actions
  ip           inet,
  user_agent   text,
  details      jsonb NOT NULL DEFAULT '{}',
  prev_hash    bytea NOT NULL,
  hash         bytea NOT NULL,             -- sha256(prev_hash || canonical(row)); §5 "Scrubbing"
  hash_version smallint NOT NULL,          -- 2: covers origin_hash and reason_hash, not the data; 1: older rows; 0: older, scrubbed
  origin_salt  bytea,                      -- NULL: no ip and user_agent, or scrubbed
  origin_hash  bytea,                      -- sha256(origin_salt || ip, user_agent)
  reason_salt  bytea,
  reason_hash  bytea,
  PRIMARY KEY (occurred_at, id),
  UNIQUE (chain_key, seq, occurred_at)
) PARTITION BY RANGE (occurred_at);        -- monthly partitions; dropped after retention
-- App DB role: INSERT + SELECT only. No UPDATE/DELETE: the jobs scrub and drop
-- partitions through two narrow SECURITY DEFINER functions (§5).

CREATE TABLE audit_chain_checkpoints (     -- the last event retention dropped from a chain
  chain_key  text PRIMARY KEY,
  seq        bigint NOT NULL,
  hash       bytea NOT NULL,
  dropped_at timestamptz NOT NULL DEFAULT now()
);
-- App DB role: SELECT only; a Tenant sees its own chain. The same goes for
-- audit_legacy_chains (chain_key, last_seq): how far hash_version 0 and 1 may go.

CREATE TABLE outbox_events (
  id              uuid PRIMARY KEY,
  tenant_id       uuid,
  type            text NOT NULL,
  payload         jsonb NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  processed_at    timestamptz,
  attempts        int NOT NULL DEFAULT 0,          -- dispatch attempts
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error      text,                            -- scrubbed, ≤ 500 chars
  dead_at         timestamptz                      -- retries exhausted (24 h); replayable
);
CREATE INDEX ON outbox_events (next_attempt_at) WHERE processed_at IS NULL AND dead_at IS NULL;
-- RLS: standard tenant_isolation policy. The worker reads it in platform scope.

CREATE TABLE worker_job_runs (           -- last run of each scheduled job (one run per interval cluster-wide)
  name        text PRIMARY KEY,
  last_run_at timestamptz NOT NULL
);

CREATE TABLE webhook_endpoints (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  url          text NOT NULL,
  event_types  text[] NOT NULL CHECK (cardinality(event_types) > 0),
  secret_enc   bytea NOT NULL,
  key_version  int NOT NULL,
  enabled      boolean NOT NULL DEFAULT true,
  version      bigint NOT NULL DEFAULT 1,  -- the ETag
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE webhook_deliveries (
  id            uuid PRIMARY KEY,
  endpoint_id   uuid NOT NULL,             -- no foreign key: a dispatch batch would hold the endpoint against its deletion
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  event_id      uuid NOT NULL REFERENCES outbox_events(id),
  attempt       int NOT NULL DEFAULT 0,    -- since queued_at
  status        text NOT NULL,             -- pending | delivered | failed
  next_attempt_at timestamptz,             -- only while pending; during an attempt, the end of its lease
  last_status_code int,
  last_error    text,                      -- one of a few fixed texts, or the status
  created_at    timestamptz NOT NULL DEFAULT now(),
  queued_at     timestamptz NOT NULL DEFAULT now(),  -- the 24 h of retries start here; a replay renews it
  UNIQUE (endpoint_id, event_id)
);
-- RLS on both: standard tenant_isolation policy. The worker works in platform scope.

CREATE TABLE notification_templates (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,   -- platform defaults are files in the binary
  kind       text NOT NULL,             -- code | reset | invitation | notice.<security notice>
  channel    text NOT NULL CHECK (channel IN ('email', 'sms')),
  locale     text NOT NULL,             -- en | am
  subject    text,                      -- email only
  body       text NOT NULL,             -- plain text with {{.Name}} placeholders only
  updated_at timestamptz NOT NULL DEFAULT now(),
  version    bigint NOT NULL DEFAULT 1, -- 00031: the ETag; the platform's text is version 0
  UNIQUE (tenant_id, kind, channel, locale)
);

CREATE TABLE sms_usage (                 -- policy sms.daily_budget (docs/08 §5)
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  day       date NOT NULL,               -- UTC
  sent      int  NOT NULL CHECK (sent > 0),
  PRIMARY KEY (tenant_id, day)
);

CREATE TABLE assets (                    -- tenant logos: 00031, internal/branding
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  content_type text NOT NULL CHECK (content_type IN ('image/png','image/jpeg')),
  bytes       bytea NOT NULL,           -- 1–262144 (CHECK), re-encoded server-side (no SVG)
  created_at  timestamptz NOT NULL DEFAULT now()
);                                       -- served to anyone who has both IDs: the login pages show them (docs/08 §4)

CREATE TABLE idempotency_keys (           -- docs/07 §1
  caller       text NOT NULL,             -- client:<uuid> (later: account:<uuid>, consoles and /me)
  key          text NOT NULL,
  request_mac  bytea NOT NULL,            -- HMAC of method, path, query and body: a body may hold a temporary password
  status_code  int,                       -- NULL while the first request is running
  response_enc bytea,                     -- envelope-encrypted: an answer may show a secret once
  key_version  int NOT NULL,              -- of request_mac and response_enc
  expires_at   timestamptz NOT NULL,      -- 1 min while it runs (a crash frees the key), then 24 h
  PRIMARY KEY (caller, key)
);
```

## 3. Row-level security

Each request opens a transaction and sets:

```sql
SET LOCAL app.tenant_id = '<uuid>';   -- tenant-scoped requests
SET LOCAL app.scope     = 'tenant';   -- or 'platform' / 'account'
```

Policy applied to every table with a `tenant_id`. The predicate lives in one
function, `public.tenant_visible()`, created by the baseline migration
(`db/migrations/00001_baseline.sql`) together with `public.app_scope()` and
`public.app_tenant_id()`:

```sql
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memberships
  USING (public.tenant_visible(tenant_id))
  WITH CHECK (public.tenant_visible(tenant_id));

-- tenant_visible(t) is:
--   app_scope() IN ('platform','account')
--   OR (app_scope() = 'tenant' AND t = app_tenant_id())
```

An unset scope or tenant matches nothing, and `WITH CHECK` stops a Tenant
from writing another Tenant's rows. The `tenants` table carries the same policy
on `id`. RLS applies per table, so every `audit_events` partition gets the
policy too (`audit_restrict_grants()`, run whenever the worker creates one).
A guard test (`internal/platform/db/rls_guard_test.go`) fails if any table or
partition with a `tenant_id` column lacks RLS enabled, forced and the
`tenant_isolation` policy. Migration 00012 made every Account that held a Grant
an active Member (`added_via = 'migration'`, uuid v7 stamped with the first
Grant's time) of that Grant's Tenant; Accounts without a Grant get no
Membership from it (`iam seed` adds the dev ones). The application sets both with
`set_config(..., true)` (parameterised `SET LOCAL`) through
`db.Pool.InTenantTx`, `InAccountTx` and `InPlatformTx`.

- `account` scope (account portal, login) is limited in the app layer to rows of the signed-in Account. Two exceptions (123ru7v3k7d): `db.WithinAccountScope` lifts one step of a Tenant's request into it, in a savepoint, to write a new Account and its events, which no Tenant owns; and the `idempotency_keys` table, which has no Tenant, is reached in it.
- `platform` scope is set only by the Platform console / worker code paths, which are audited, and for reads of global configuration that no Tenant owns on the protocol path (Clients and signing keys during authorize/token, before an Active Tenant is known). Those tables have no tenant RLS. Decided in M2 (123ru7v3k74): `clients` keeps no tenant RLS, because the protocol path must read a Client before any Tenant is known; a Tenant Client's ownership (`owner_tenant_id`) and a Platform Client's per-Tenant enablement (`tenant_client_enablements`, which has RLS) are enforced in the app (Platform vs Tenant Clients, M2). The RLS guard test lists `clients` as its one recorded exemption. Since 123ru7v3k78 the trigger `clients_scope_guard` holds the write side for every writer (outside platform scope: no `first_party` change, only the transaction's own Tenant Clients, and no unscoped writes except by the table owner), and an enablement change bumps the Client's `version` (trigger `tenant_client_enablements_touch`).
- Cross-tenant isolation suite (123ru7v3k79, `internal/isolation/README.md`, `make test-isolation`, its own CI step): in one Tenant's scope, as the application role, every tenant table hides another Tenant's rows and refuses to update, delete, insert or move rows across, each insert case with a positive control; no scope sees no rows; a coverage guard fails for a tenant table without a case. The token layer (`internal/web`, `TestIsolation*`) covers `tenant` tampering, Tenant Clients, codes and refresh tokens across Tenants; `isolationtest.ExpectNotFound` is the harness for the Management API's 404 cases (M5). `IAM_TEST_REQUIRE_SERVICES` makes a missing database fail the suite instead of skipping it.
- Database roles: `iam_app` (RLS enforced; no UPDATE/DELETE on `audit_events`), `iam_worker` (the same rights; the purge jobs need no more, see §5), `iam_migrator` (DDL). The application never connects as a superuser or as the table owner. `serve`/`worker` use `IAM_DB_URL` (app role) and `iam migrate` uses `IAM_MIGRATE_DB_URL` (migrator). The dev stack creates `iam_app` in `deploy/compose/postgres-init/`; production roles are provisioned with the production deployment (M8).
- **`@>` filters and RLS** (123ru7v3cjf): in a tenant-scoped query PostgreSQL does not use `memberships_attr_gin`. RLS conditions must be checked before any operator that is not leakproof, and `@>` is not (only a superuser could mark it so, which would weaken the isolation). An attribute filter therefore reads the Tenant's Memberships through the `(tenant_id, account_id)` index and checks each: 30 ms for a Tenant with 20,000 Members, growing with the Tenant's size, not the platform's. The GIN index serves only roles that bypass RLS.
- A tenant-scoped API listing users **joins through `memberships`** (which RLS filters) to `accounts`, so a Tenant never sees Accounts that are not its Members.

## 4. Redis keys

Every key carries the prefix `iam:` and is built by the helpers in `internal/platform/redis/keys.go`. The Identifier in OTP keys is pseudonymised (SHA-256 of the normalised value; an HMAC under a master-key-derived key from M3), so key listings do not show emails or phone numbers in clear. Redis is an optional readiness check: when it is down `/health/ready` reports `degraded` but stays 200 (ADR 0006).

| Key | Value | TTL |
|---|---|---|
| `ar:{id}` | OIDC AuthRequest (client, redirect, PKCE challenge, nonce, scopes, tenant hint; then the login result and the resolved Active Tenant). The ID is 128 random bits (it travels in the login URL). Completed once; one code per request | 10 min; shortened to the code's 60 s once the code is issued |
| `code:{sha256}` | SHA-256 of the auth code → AuthRequest ID (session and grant join in later tickets). zitadel/oidc builds the code as AES-GCM of the AuthRequest ID under a key derived from the master key | 60 s, consumed with `GETDEL` |
| `ses:{sha256 of the cookie token}` | Cached IAM Session (no token in the key or value) | ≤ idle timeout |
| `otp:{purpose}:{identifier}` (HMAC of the Identifier, and of the Account for a sign-in code) | HMAC of the email/SMS one-time code, wrong-attempt count, send count, last send time (Redis hash) | 10 min from the last send; 15 min for a password reset |
| `reset:{sha256 of the ticket}` | Account and Identifier (IDs) of a password reset whose code was right (F12) | 15 min, consumed with `GETDEL` |
| `idf:{id}` | Email address or phone number an Account wants to add, until its code is entered (docs/06 §4) | 10 min |
| `keep:{sha256 of the ticket}` | Account that its owner may keep from deletion (F15); used once | 10 min |
| `rl:{scope}:{key}` | Sliding-window rate-limit counters (IP, Identifier, Client, Account, country) | window |
| `pol:{tenant}:{client}:{defaults}:{ver}` | Effective policy | 10 min |
| `cli:{client_id}:{ver}` | Client config | 10 min |
| `wa:{id}` | WebAuthn ceremony: challenge, sign-in request, Account and purpose; used once | 5 min |
| `jwks` | Public JWKS document (published keys; each instance also keeps it in memory) | 1 min |

## 5. Retention & purge jobs (worker)

| Data | Rule |
|---|---|
| `refresh_tokens` used/revoked/expired | delete after 30 days |
| `iam_sessions` / `grants` revoked/expired | delete after 90 days |
| `sms_usage` | delete days older than 90 days |
| `outbox_events` processed | delete after 7 days; while a `webhook_deliveries` row refers to it, with that row (a replay needs the payload) |
| `outbox_events` dead-lettered | delete after 30 days (replay before then) |
| `webhook_deliveries` | keep 30 days after it was last queued, longer while `pending` |
| `audit_events` | drop monthly partitions older than retention (default 12 months) |
| Tenants `suspended` > 30 days | purge (F15) |
| Accounts `pending_deletion` > 14 days | purge, scrub personal data from audit rows |
| Orphaned Accounts idle 12 months | warn at 11 months, purge at 12 |
| `used_client_assertions`, `idempotency_keys` | delete after expiry |

Built in 123ru7v3chk (`internal/worker`): each rule is a job that takes an advisory lock, so one worker does it, once per interval. The time counts from the first of the events named, and a row goes at the moment its time is over, not before. A job that works on Accounts or Tenants does each in its own transaction and checks again, under a lock, that it is still due; one that fails does not stop the others. A failed job runs again after 5 minutes. A worker runs one job at a time, since a run can hold two database connections. Metrics and alerts: [11 §6](11-operations.md). A run that changed something is audited as `job.completed` (job, count) on the platform chain, with the result `failure` if part of it is still to do. The purge of old tokens, Grants and sessions waits for nobody: a Grant in use is left for the next run. A used refresh token is known for 30 days; replayed later it is refused like any unknown token, without revoking the Grant.

**Scrubbing an Account** (`audit_scrub_account`). What goes: the IP and User-Agent of the events the Account caused (also as a Platform Admin), or that have it as subject and no known actor (a failed sign-in), the reasons written about it, and the security notices to it in the outbox, which repeat them. What stays: IDs, action, time, result, and `details`, which by rule hold no personal data (IDs, kinds, counts, keys). Somebody else's IP stays, also on an event about the Account.

- The chain still verifies. Its hash covers a salted hash of the personal data instead of the data; scrubbing deletes the data and the salt. Without the salt, the hash that stays cannot be used to try out IP addresses.
- Events from before this (`hash_version` 1) have the data in their hash. A scrubbed one becomes version 0: only its place in the chain is checked. `audit.Verify` accepts versions 0 and 1 only up to where the chain was when this came (`audit_legacy_chains`), so that calling an event old cannot hide an edit.
- The function refuses an Account that still exists, and the append-only trigger lets nothing through but this change.

**Audit retention** (`audit_drop_partitions`). A month is dropped when its last day is more than 12 months ago; the function never keeps less, whoever calls it. Each chain first gets a checkpoint, from which new events and `audit.Verify` continue. Dropping keeps everybody from the log for a moment, so it never queues for its lock: it tries for about 5 s, and otherwise again at the next run.
