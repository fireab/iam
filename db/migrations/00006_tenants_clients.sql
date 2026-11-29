-- +goose Up
-- One seeded Tenant and the OAuth Client registry (docs/05-data-model.md
-- §2.2–2.4). M1 runs with a single Tenant: the tenants table is minimal
-- here and gains policies, memberships and RLS-scoped children in M2.
-- Clients are read during OAuth before any Tenant is known, so they are
-- not tenant-RLS tables; Tenant ownership and enablement arrive in M2.

CREATE TYPE tenant_status AS ENUM ('active', 'suspended', 'deleted');

CREATE TABLE tenants (
  id           uuid PRIMARY KEY,
  slug         citext NOT NULL UNIQUE,      -- used in ?tenant= and URLs
  name         text NOT NULL,
  status       tenant_status NOT NULL DEFAULT 'active',
  suspended_at timestamptz,
  purge_after  timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT tenants_slug_format CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
);

CREATE TYPE client_type  AS ENUM ('public', 'confidential', 'service');
CREATE TYPE client_owner AS ENUM ('platform', 'tenant');

CREATE TABLE clients (
  id                        uuid PRIMARY KEY,
  client_id                 text NOT NULL,   -- public identifier used in OAuth
  version                   bigint NOT NULL DEFAULT 1,  -- bumped on every change; cache key part
  owner                     client_owner NOT NULL,
  owner_tenant_id           uuid REFERENCES tenants(id) ON DELETE CASCADE,  -- NULL for platform
  type                      client_type NOT NULL,
  name                      text NOT NULL,
  first_party               boolean NOT NULL DEFAULT false,   -- only Platform Admin may set
  development               boolean NOT NULL DEFAULT false,   -- may use http loopback redirect URIs
  token_endpoint_auth       text NOT NULL,
  backchannel_logout_uri    text,
  post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
  audience                  text,
  introspection_enabled     boolean NOT NULL DEFAULT false,
  allowed_scopes            text[] NOT NULL DEFAULT '{}',
  enabled                   boolean NOT NULL DEFAULT true,
  created_at                timestamptz NOT NULL DEFAULT now(),
  updated_at                timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT clients_client_id_unique UNIQUE (client_id),
  CONSTRAINT clients_client_id_format CHECK (client_id ~ '^[A-Za-z0-9._-]{3,64}$'),
  CONSTRAINT clients_owner_tenant CHECK ((owner = 'platform') = (owner_tenant_id IS NULL)),
  CONSTRAINT clients_service_owner CHECK (type <> 'service' OR owner = 'tenant'),
  -- docs/03 §4: public Clients authenticate with PKCE only; the others with
  -- a key or a secret.
  CONSTRAINT clients_auth_method CHECK (
    (type = 'public' AND token_endpoint_auth = 'none') OR
    (type <> 'public' AND token_endpoint_auth IN ('private_key_jwt', 'client_secret_basic')))
);

-- Every change to a Client or the configuration cached with it (redirect
-- URIs, keys) bumps clients.version, so a cache entry keyed by the old
-- version is never used again (cli:{client_id}:{version}, docs/05 §4). The
-- trigger makes this hold for every writer, including manual SQL.
-- +goose StatementBegin
CREATE FUNCTION clients_bump_version() RETURNS trigger
  LANGUAGE plpgsql AS $$
BEGIN
  NEW.version := OLD.version + 1;
  NEW.updated_at := now();
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER clients_version BEFORE UPDATE ON clients
  FOR EACH ROW EXECUTE FUNCTION clients_bump_version();

-- Child rows touch their Client, which fires clients_version.
-- +goose StatementBegin
CREATE FUNCTION clients_touch_parent() RETURNS trigger
  LANGUAGE plpgsql AS $$
BEGIN
  UPDATE clients SET updated_at = now()
  WHERE id = CASE WHEN TG_OP = 'DELETE' THEN OLD.client_id ELSE NEW.client_id END;
  RETURN NULL;
END $$;
-- +goose StatementEnd

CREATE TABLE client_redirect_uris (
  client_id uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  uri       text NOT NULL,                  -- exact match
  PRIMARY KEY (client_id, uri)
);

CREATE TABLE client_secrets (
  id          uuid PRIMARY KEY,
  client_id   uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  secret_hash bytea NOT NULL,               -- SHA-256 of a 256-bit random secret
  expires_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX client_secrets_client ON client_secrets (client_id);
CREATE TRIGGER client_redirect_uris_touch AFTER INSERT OR UPDATE OR DELETE ON client_redirect_uris
  FOR EACH ROW EXECUTE FUNCTION clients_touch_parent();

CREATE TABLE client_jwks (                  -- public keys for private_key_jwt
  id        uuid PRIMARY KEY,
  client_id uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  kid       text NOT NULL,
  jwk       jsonb NOT NULL,
  CONSTRAINT client_jwks_kid_unique UNIQUE (client_id, kid)
);
CREATE TRIGGER client_jwks_touch AFTER INSERT OR UPDATE OR DELETE ON client_jwks
  FOR EACH ROW EXECUTE FUNCTION clients_touch_parent();

-- private_key_jwt replay protection: each (client, jti) is accepted once.
-- Scoped per Client so one Client cannot burn another's jti values.
CREATE TABLE used_client_assertions (
  client_id  text NOT NULL,
  jti        text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (client_id, jti)
);
CREATE INDEX used_client_assertions_expiry ON used_client_assertions (expires_at);

-- +goose Down
DROP TABLE used_client_assertions;
DROP TABLE client_jwks;
DROP TABLE client_secrets;
DROP TABLE client_redirect_uris;
DROP TABLE clients;
DROP FUNCTION clients_touch_parent();
DROP FUNCTION clients_bump_version();
DROP TYPE client_owner;
DROP TYPE client_type;
DROP TABLE tenants;
DROP TYPE tenant_status;
