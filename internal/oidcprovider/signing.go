package oidcprovider

import (
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/token"
)

// signTimeout bounds one signature. The v1 Signer signs in memory; a KMS-
// backed Signer (docs/08 §3) makes a network call here.
const signTimeout = 5 * time.Second

// signingKey hands zitadel/oidc a key it cannot read: Key() is a go-jose
// OpaqueSigner that calls back into our token.Signer, so every token the
// library issues is signed by our Signer and the private key never leaves
// internal/token (ADR 0001, docs/08 §3).
type signingKey struct {
	signer token.Signer
}

var _ op.SigningKey = signingKey{}

func (k signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return k.signer.Algorithm() }

func (k signingKey) ID() string { return k.signer.KeyID() }

// Key returns the opaque signer; each signature gets its own bounded
// context.
func (k signingKey) Key() any { return token.TimedOpaqueSigner(k.signer, signTimeout) }

// publicKey is one JWKS entry in the form zitadel/oidc's KeySet expects.
type publicKey struct{ jose.JSONWebKey }

var _ op.Key = publicKey{}

func (k publicKey) ID() string { return k.KeyID }
func (k publicKey) Algorithm() jose.SignatureAlgorithm {
	return jose.SignatureAlgorithm(k.JSONWebKey.Algorithm)
}
func (k publicKey) Use() string { return k.JSONWebKey.Use }
func (k publicKey) Key() any    { return k.JSONWebKey.Key }

// keySet returns the published public keys (next, active, recently retired).
func keySet(s token.Signer) []op.Key {
	jwks := s.JWKS()
	out := make([]op.Key, len(jwks.Keys))
	for i, k := range jwks.Keys {
		out[i] = publicKey{k}
	}
	return out
}
