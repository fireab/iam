// Package token assembles claims and signs tokens. Every signature goes
// through the Signer interface (docs/08-security.md §3): in v1 it is backed by
// envelope-decrypted keys held in memory; later it can be backed by Vault
// Transit or a cloud KMS without changing callers.
package token

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	_ "crypto/sha256" // registers SHA-256 for crypto.SHA256 thumbprints
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	iamcrypto "github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Signer signs token payloads and publishes the keys that verify them.
type Signer interface {
	// Sign returns a compact JWS over payload, with the active key's kid in
	// its header.
	Sign(payload []byte) (string, error)
	// KeyID is the kid of the active signing key.
	KeyID() string
	// JWKS is the public key set (next, active and retired keys).
	JWKS() jose.JSONWebKeySet
}

// KeyStore creates and loads signing keys. Private keys exist in plain form
// only in memory; in PostgreSQL they are envelope ciphertext bound to their
// kid.
type KeyStore struct {
	pool    *db.Pool
	keyring *iamcrypto.Keyring
	now     func() time.Time
}

// NewKeyStore returns a KeyStore using the database and master keyring.
func NewKeyStore(pool *db.Pool, keyring *iamcrypto.Keyring) *KeyStore {
	return &KeyStore{pool: pool, keyring: keyring, now: time.Now}
}

// EnsureActiveKey creates and activates an ES256 key if none is active. It is
// safe when several instances start at once: creation is serialised by an
// advisory lock. Key rotation (next → active → retired) runs in the worker.
func (s *KeyStore) EnsureActiveKey(ctx context.Context) (created bool, err error) {
	err = s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockSigningKeys(ctx); err != nil {
			return fmt.Errorf("lock signing keys: %w", err)
		}
		if _, err := q.GetActiveSigningKey(ctx); err == nil {
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read active signing key: %w", err)
		}
		params, err := s.newKey(dbgen.KeyStatusActive)
		if err != nil {
			return err
		}
		if err := q.InsertSigningKey(ctx, params); err != nil {
			return fmt.Errorf("insert signing key: %w", err)
		}
		created = true
		return nil
	})
	return created, err
}

// newKey generates an ES256 key pair and seals the private key.
func (s *KeyStore) newKey(status dbgen.KeyStatus) (dbgen.InsertSigningKeyParams, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, fmt.Errorf("generate signing key: %w", err)
	}
	kid, err := thumbprintKID(&priv.PublicKey)
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, err
	}
	pub := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}
	pubJSON, err := json.Marshal(pub)
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, fmt.Errorf("encode public key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, fmt.Errorf("encode private key: %w", err)
	}
	sealed, version, err := s.keyring.Seal(der, keyAAD(kid))
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, err
	}

	params := dbgen.InsertSigningKeyParams{
		ID:               uuid.Must(uuid.NewV7()),
		Kid:              kid,
		Alg:              string(jose.ES256),
		PublicJwk:        pubJSON,
		PrivateEnc:       sealed,
		MasterKeyVersion: int32(version), // #nosec G115 -- ParseKeyring bounds versions to 1..MaxInt32
		Status:           status,
	}
	if status == dbgen.KeyStatusActive {
		params.ActivatedAt = pgtype.Timestamptz{Time: s.now(), Valid: true}
	}
	return params, nil
}

// LoadSigner reads the active key (decrypting it) and the published public
// keys, and returns a Signer holding them in memory.
func (s *KeyStore) LoadSigner(ctx context.Context) (Signer, error) {
	var (
		active    dbgen.GetActiveSigningKeyRow
		published []dbgen.ListPublishedSigningKeysRow
	)
	err := s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		if active, err = q.GetActiveSigningKey(ctx); err != nil {
			return fmt.Errorf("read active signing key: %w", err)
		}
		if published, err = q.ListPublishedSigningKeys(ctx); err != nil {
			return fmt.Errorf("list signing keys: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	der, err := s.keyring.Open(active.PrivateEnc, int(active.MasterKeyVersion), keyAAD(active.Kid))
	if err != nil {
		return nil, fmt.Errorf("decrypt signing key %s: %w", active.Kid, err)
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse signing key %s: %w", active.Kid, err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.SignatureAlgorithm(active.Alg), Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), active.Kid),
	)
	if err != nil {
		return nil, fmt.Errorf("signer for %s: %w", active.Kid, err)
	}

	var jwks jose.JSONWebKeySet
	for _, k := range published {
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(k.PublicJwk, &jwk); err != nil {
			return nil, fmt.Errorf("decode public key %s: %w", k.Kid, err)
		}
		jwks.Keys = append(jwks.Keys, jwk)
	}
	return &localSigner{kid: active.Kid, signer: signer, jwks: jwks}, nil
}

// localSigner is the v1 Signer: keys decrypted into memory.
type localSigner struct {
	kid    string
	signer jose.Signer
	jwks   jose.JSONWebKeySet
}

func (s *localSigner) Sign(payload []byte) (string, error) {
	jws, err := s.signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return jws.CompactSerialize()
}

func (s *localSigner) KeyID() string { return s.kid }

func (s *localSigner) JWKS() jose.JSONWebKeySet { return s.jwks }

// keyAAD binds a sealed private key to its kid, so ciphertext cannot be
// swapped between rows.
func keyAAD(kid string) []byte { return []byte("signing_key:" + kid) }

// thumbprintKID derives the kid from the RFC 7638 JWK thumbprint, so it is
// stable and unique per key.
func thumbprintKID(pub *ecdsa.PublicKey) (string, error) {
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("key thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}
