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
	"crypto/sha256" // also registers SHA-256 for crypto.SHA256 thumbprints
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
	// SignPayload returns the raw JWS signature (RFC 7518 form, e.g. the
	// 64-byte r||s of ES256) over a JWS signing input, made with the active
	// key. It serves JOSE libraries that assemble the token themselves
	// (zitadel/oidc via a go-jose OpaqueSigner), so they never hold the key.
	SignPayload(ctx context.Context, signingInput []byte) ([]byte, error)
	// Algorithm is the alg of the active signing key.
	Algorithm() jose.SignatureAlgorithm
	// PublicKey is the public JWK of the active signing key.
	PublicKey() jose.JSONWebKey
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
	if !ok || active.Alg != string(jose.ES256) || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("signing key %s: unsupported key type or alg %q", active.Kid, active.Alg)
	}
	// The decrypted key must be the one its kid names (no key confusion).
	if tp, err := thumbprintKID(&key.PublicKey); err != nil || tp != active.Kid {
		return nil, fmt.Errorf("signing key %s: key does not match its kid", active.Kid)
	}
	jwks, err := publicSet(published)
	if err != nil {
		return nil, err
	}
	return &localSigner{kid: active.Kid, key: key, jwks: jwks}, nil
}

// localSigner is the v1 Signer: the active key decrypted into memory. Every
// signature, including Sign's, is made by SignPayload, the one place that
// touches the key.
type localSigner struct {
	kid  string
	key  *ecdsa.PrivateKey
	jwks jose.JSONWebKeySet
}

func (s *localSigner) Sign(ctx context.Context, payload []byte) (string, error) {
	return SignWithType(ctx, s, TypeJWT, payload)
}

// Token types for the JWS typ header.
const (
	TypeJWT         = "JWT"
	TypeAccessToken = "at+jwt" // RFC 9068 JWT access tokens
)

// SignWithType signs payload as a compact JWS with the active key, its kid
// and the given typ header, through s (the key never leaves the Signer).
func SignWithType(ctx context.Context, s Signer, typ string, payload []byte) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: s.Algorithm(), Key: OpaqueSigner(ctx, s)},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader(jose.HeaderKey("kid"), s.KeyID()),
	)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return jws.CompactSerialize()
}

// SignPayload makes an ES256 signature: ECDSA P-256 over SHA-256, encoded as
// the fixed-length r||s that JWS requires (RFC 7518 §3.4).
func (s *localSigner) SignPayload(_ context.Context, signingInput []byte) ([]byte, error) {
	digest := sha256.Sum256(signingInput)
	r, ss, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	ss.FillBytes(out[32:])
	return out, nil
}

func (s *localSigner) Algorithm() jose.SignatureAlgorithm { return jose.ES256 }

func (s *localSigner) PublicKey() jose.JSONWebKey {
	return jose.JSONWebKey{Key: &s.key.PublicKey, KeyID: s.kid, Algorithm: string(jose.ES256), Use: "sig"}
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

// OpaqueSigner adapts a Signer to go-jose's OpaqueSigner, so a JOSE library
// can produce tokens without ever holding the private key. go-jose's
// interface carries no context, so ctx is bound here: use it for one token.
func OpaqueSigner(ctx context.Context, s Signer) jose.OpaqueSigner {
	return opaque{s: s, ctx: func() (context.Context, context.CancelFunc) { return ctx, func() {} }}
}

// TimedOpaqueSigner is OpaqueSigner for a long-lived holder (a library's
// signing key): each signature gets its own context bounded by timeout,
// since there is no request context to bind once. A KMS-backed Signer gets
// no request cancellation or trace parent this way.
func TimedOpaqueSigner(s Signer, timeout time.Duration) jose.OpaqueSigner {
	return opaque{s: s, ctx: func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), timeout)
	}}
}

type opaque struct {
	s   Signer
	ctx func() (context.Context, context.CancelFunc)
}

func (o opaque) Public() *jose.JSONWebKey {
	k := o.s.PublicKey()
	return &k
}

func (o opaque) Algs() []jose.SignatureAlgorithm { return []jose.SignatureAlgorithm{o.s.Algorithm()} }

func (o opaque) SignPayload(payload []byte, alg jose.SignatureAlgorithm) ([]byte, error) {
	if alg != o.s.Algorithm() {
		return nil, fmt.Errorf("sign: alg %s requested, key is %s", alg, o.s.Algorithm())
	}
	ctx, cancel := o.ctx()
	defer cancel()
	return o.s.SignPayload(ctx, payload)
}

// PublishedJWKS reads the public keys that belong in JWKS now: announced
// (next), active, and retired within RetiredKeyWindow.
func (s *KeyStore) PublishedJWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	var published []dbgen.ListPublishedSigningKeysRow
	err := s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		published, err = dbgen.New(tx).ListPublishedSigningKeys(ctx, RetiredKeyWindow.Seconds())
		return err
	})
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("list signing keys: %w", err)
	}
	return publicSet(published)
}

// publicSet builds a JWKS from key rows: only public halves, use=sig, and
// each key checked against its row's kid and alg.
func publicSet(rows []dbgen.ListPublishedSigningKeysRow) (jose.JSONWebKeySet, error) {
	var jwks jose.JSONWebKeySet
	for _, k := range rows {
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(k.PublicJwk, &jwk); err != nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("decode public key %s: %w", k.Kid, err)
		}
		if jwk.KeyID != k.Kid || jwk.Algorithm != k.Alg {
			return jose.JSONWebKeySet{}, fmt.Errorf("public key %s: kid or alg does not match its row", k.Kid)
		}
		pub := jwk.Public()
		if !pub.Valid() {
			return jose.JSONWebKeySet{}, fmt.Errorf("public key %s: not a valid public key", k.Kid)
		}
		pub.Use = "sig"
		jwks.Keys = append(jwks.Keys, pub)
	}
	return jwks, nil
}
