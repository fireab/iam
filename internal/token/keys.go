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

// RetiredKeyWindow is how long a retired key stays in JWKS: longer than the
// longest-lived token it can have signed, plus a buffer (docs/08-security.md
// §3). Access and ID tokens live at most an hour.
const RetiredKeyWindow = 24 * time.Hour

// Signer signs token payloads and publishes the keys that verify them. It
// takes a context and can fail so that a remote backend (Vault Transit, a
// cloud KMS) can replace the in-memory one without changing callers.
type Signer interface {
	// Sign returns a compact JWS over payload, with the active key's kid in
	// its header.
	Sign(ctx context.Context, payload []byte) (string, error)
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

// EnsureActiveKey makes sure a key is active: it promotes an announced
// ("next") key if there is one, otherwise creates and activates an ES256 key.
// It is safe when several instances start at once: the work is serialised by
// an advisory lock. Scheduled rotation (next → active → retired) belongs to
// the worker.
func (s *KeyStore) EnsureActiveKey(ctx context.Context) (created bool, err error) {
	err = s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.AdvisoryXactLock(ctx, dbgen.AdvisoryXactLockParams{
			Namespace: db.LockNamespace, Key: db.LockSigningKeys,
		}); err != nil {
			return fmt.Errorf("lock signing keys: %w", err)
		}
		if _, err := q.GetActiveSigningKey(ctx); err == nil {
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read active signing key: %w", err)
		}
		if _, err := q.PromoteNextSigningKey(ctx); err == nil {
			return nil // an announced key is already in JWKS; prefer it
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("promote next signing key: %w", err)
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
	defer clear(der)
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
		if published, err = q.ListPublishedSigningKeys(ctx, RetiredKeyWindow.Seconds()); err != nil {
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
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	clear(der)
	if err != nil {
		return nil, fmt.Errorf("parse signing key %s: %w", active.Kid, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || active.Alg != string(jose.ES256) {
		return nil, fmt.Errorf("signing key %s: unsupported key type or alg %q", active.Kid, active.Alg)
	}
	// The decrypted key must be the one its kid names (no key confusion).
	if tp, err := thumbprintKID(&key.PublicKey); err != nil || tp != active.Kid {
		return nil, fmt.Errorf("signing key %s: key does not match its kid", active.Kid)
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
		if jwk.KeyID != k.Kid || jwk.Algorithm != k.Alg {
			return nil, fmt.Errorf("public key %s: kid or alg does not match its row", k.Kid)
		}
		// Publish only the public half, whatever the row holds.
		pub := jwk.Public()
		if !pub.Valid() {
			return nil, fmt.Errorf("public key %s: not a valid public key", k.Kid)
		}
		pub.Use = "sig"
		jwks.Keys = append(jwks.Keys, pub)
	}
	return &localSigner{kid: active.Kid, signer: signer, jwks: jwks}, nil
}

// localSigner is the v1 Signer: keys decrypted into memory.
type localSigner struct {
	kid    string
	signer jose.Signer
	jwks   jose.JSONWebKeySet
}

func (s *localSigner) Sign(_ context.Context, payload []byte) (string, error) {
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
