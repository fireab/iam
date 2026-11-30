package oidcprovider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// fakeSigner is a token.Signer that counts its signatures, to prove the
// library signs through it.
type fakeSigner struct {
	key   *ecdsa.PrivateKey
	calls int
}

func (f *fakeSigner) Sign(context.Context, []byte) (string, error) { panic("not used") }

func (f *fakeSigner) SignPayload(_ context.Context, in []byte) ([]byte, error) {
	f.calls++
	d := sha256.Sum256(in)
	r, s, err := ecdsa.Sign(rand.Reader, f.key, d[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

func (f *fakeSigner) Algorithm() jose.SignatureAlgorithm { return jose.ES256 }
func (f *fakeSigner) PublicKey() jose.JSONWebKey {
	return jose.JSONWebKey{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}
}
func (f *fakeSigner) KeyID() string { return "k1" }
func (f *fakeSigner) JWKS() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.PublicKey()}}
}

func TestLibrarySignsThroughOurSigner(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fs := &fakeSigner{key: key}

	// The same path zitadel/oidc uses for every token it issues.
	signer, err := op.SignerFromKey(signingKey{fs})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(jwt.Claims{Subject: "acc_1", Issuer: "https://iam.example.com"}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if fs.calls != 1 {
		t.Fatalf("our Signer was called %d times, want 1", fs.calls)
	}
	if _, isPrivate := (signingKey{fs}).Key().(*ecdsa.PrivateKey); isPrivate {
		t.Fatal("the library was handed a private key")
	}

	// It verifies with the published JWKS, and carries our kid.
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Headers[0].KeyID != "k1" {
		t.Errorf("kid = %q", tok.Headers[0].KeyID)
	}
	keys := keySet(fs.JWKS())
	var claims jwt.Claims
	if err := tok.Claims(keys[0].Key(), &claims); err != nil || claims.Subject != "acc_1" {
		t.Fatalf("verify with JWKS: %v (%+v)", err, claims)
	}
	if keys[0].ID() != "k1" || keys[0].Algorithm() != jose.ES256 || keys[0].Use() != "sig" {
		t.Errorf("key set entry = %s %s %s", keys[0].ID(), keys[0].Algorithm(), keys[0].Use())
	}

	// A wrong alg is refused rather than signed.
	if _, err := (signingKey{fs}).Key().(jose.OpaqueSigner).SignPayload([]byte("x"), jose.RS256); err == nil {
		t.Error("RS256 request signed with an ES256 key")
	}
}
