package iammw_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

func mintRSA(t testing.TB, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := jws.CompactSerialize()
	return s
}

// TestKeyTypesMustFitTheAlgorithm: RS256 works with a real RSA key of at
// least 2048 bits; a short key, a key for another purpose or another
// algorithm, and a key of the wrong type never verify.
func TestKeyTypesMustFitTheAlgorithm(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- a deliberately short key, to prove it is refused
	if err != nil {
		t.Fatal(err)
	}
	ec := newKey(t)
	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &rsa2048.PublicKey, KeyID: "rsa-ok", Algorithm: "RS256", Use: "sig"},
		{Key: &rsa1024.PublicKey, KeyID: "rsa-short", Algorithm: "RS256", Use: "sig"},
		{Key: &ec.PublicKey, KeyID: "ec-ok", Algorithm: "ES256", Use: "sig"},
		{Key: &ec.PublicKey, KeyID: "ec-enc", Algorithm: "ES256", Use: "enc"},
		{Key: &ec.PublicKey, KeyID: "ec-wrong-alg", Algorithm: "RS256", Use: "sig"},
		{Key: &ec.PublicKey, KeyID: "ec-no-alg"},
		{Key: &rsa2048.PublicKey, KeyID: "rsa-es-alg", Algorithm: "ES256"},
		{Key: rsa2048, KeyID: "private-key-published", Algorithm: "RS256"}, // a private key in a JWKS is never used
		{Key: &ec.PublicKey}, // no kid
	}}
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: "https://iam.example.test", Audience: apiAud, TenantOf: owner(tenantA), JWKS: set, Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	c := claimsFor("https://iam.example.test", clock.Now())
	type tc struct {
		name, tok string
		want      iammw.Reason // "" = accepted
	}
	for _, x := range []tc{
		{"RS256 with a 2048-bit key", mintRSA(t, rsa2048, "rsa-ok", c), ""},
		{"RS256 with a 1024-bit key", mintRSA(t, rsa1024, "rsa-short", c), iammw.ReasonHeader},
		{"ES256 with an EC key", mint(t, ec, "ec-ok", c), ""},
		{"ES256 with an encryption key", mint(t, ec, "ec-enc", c), iammw.ReasonUnknownKey},
		{"ES256 with a key that names RS256", mint(t, ec, "ec-wrong-alg", c), iammw.ReasonHeader},
		{"ES256 with a key without an algorithm", mint(t, ec, "ec-no-alg", c), ""},
		{"ES256 naming an RSA key", mint(t, ec, "rsa-ok", c), iammw.ReasonHeader},
		{"ES256 naming a key that names ES256 but is RSA", mint(t, ec, "rsa-es-alg", c), iammw.ReasonHeader},
		{"a published private key", mintRSA(t, rsa2048, "private-key-published", c), iammw.ReasonUnknownKey},
	} {
		_, err := v.Verify(context.Background(), x.tok)
		var e *iammw.Error
		switch {
		case x.want == "" && err != nil:
			t.Errorf("%s: refused: %v", x.name, err)
		case x.want != "" && (!errors.As(err, &e) || e.Reason != x.want):
			t.Errorf("%s: %v, want reason %s", x.name, err, x.want)
		}
	}
}

func TestMalformedTokens(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	good := mint(t, key, "k1", claimsFor(iam.URL, clock.Now()))
	parts := strings.Split(good, ".")
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, tok := range map[string]string{
		"empty":                   "",
		"one part":                "abc",
		"empty header":            "." + parts[1] + "." + parts[2],
		"empty payload":           parts[0] + ".." + parts[2],
		"header not base64":       "!!!." + parts[1] + "." + parts[2],
		"header not json":         b64("not json") + "." + parts[1] + "." + parts[2],
		"header is an array":      b64("[]") + "." + parts[1] + "." + parts[2],
		"payload not base64":      parts[0] + ".!!!." + parts[2],
		"signature not base64":    parts[0] + "." + parts[1] + ".!!!",
		"payload not json":        parts[0] + "." + b64("nope") + "." + parts[2],
		"signature of wrong size": parts[0] + "." + parts[1] + "." + b64("short"),
		"a fourth part":           good + ".x",
	} {
		_, err := v.Verify(context.Background(), tok)
		var e *iammw.Error
		if !errors.As(err, &e) || e.Status != http.StatusUnauthorized || e.Code != "invalid_token" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A payload that is valid JSON but not an object, signed properly.
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("at+jwt"))
	jws, _ := signer.Sign([]byte(`["a"]`))
	arr, _ := jws.CompactSerialize()
	if _, err := v.Verify(context.Background(), arr); err == nil {
		t.Error("a payload that is an array was accepted")
	}
	// WithPrincipal / PrincipalFrom round trip, for handler tests.
	p := &iammw.Principal{AccountID: account}
	if iammw.PrincipalFrom(iammw.WithPrincipal(context.Background(), p)) != p || iammw.PrincipalFrom(context.Background()) != nil {
		t.Error("PrincipalFrom / WithPrincipal")
	}
}

func TestBadDiscovery(t *testing.T) {
	ok := func(iam *testIAM) iammw.Config {
		return iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA)}
	}
	// A jwks_uri on plain http away from loopback is a configuration error,
	// not something to wait out.
	iam := newIAM(t)
	iam.discovery = func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iam.URL, "jwks_uri": "http://keys.example.com/jwks"})
	}
	if _, err := iammw.New(context.Background(), ok(iam)); err == nil {
		t.Error("a plain http jwks_uri was accepted")
	}
	// Discovery that fails or is not JSON: the service starts, and answers 503.
	for name, f := range map[string]http.HandlerFunc{
		"not found": func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
		"not json":  func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
	} {
		iam := newIAM(t)
		iam.discovery = f
		v, err := iammw.New(context.Background(), ok(iam))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if v.Ready() {
			t.Errorf("%s: ready without keys", name)
		}
	}
	// A JWKS without a usable key never replaces keys held, and does not
	// make the verifier ready.
	iam = newIAM(t)
	v, err := iammw.New(context.Background(), ok(iam))
	if err != nil {
		t.Fatal(err)
	}
	if v.Ready() {
		t.Error("ready with an empty JWKS")
	}
}
