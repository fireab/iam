-- +goose Up
-- Token signing keys (docs/05-data-model.md §2.5, docs/08-security.md §3).
-- Global: not tenant-scoped, so no RLS. The private key is stored only as
-- envelope ciphertext bound to its kid.

CREATE TYPE key_status AS ENUM ('next', 'active', 'retired', 'revoked');

CREATE TABLE signing_keys (
  id                 uuid PRIMARY KEY,
  kid                text NOT NULL UNIQUE,
  alg                text NOT NULL CHECK (alg IN ('ES256', 'RS256')),
  public_jwk         jsonb NOT NULL,
  private_enc        bytea NOT NULL,             -- envelope-encrypted with the master key
  master_key_version int NOT NULL,
  status             key_status NOT NULL,
  activated_at       timestamptz,
  retired_at         timestamptz,                -- stays in JWKS until retired_at + max token TTL
  created_at         timestamptz NOT NULL DEFAULT now()
);

-- At most one key signs at a time.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys ((true)) WHERE status = 'active';

-- +goose Down
DROP TABLE signing_keys;
DROP TYPE key_status;
