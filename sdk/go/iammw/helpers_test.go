package iammw_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	tenantA = "ten_01900000-0000-7000-8000-00000000000a"
	tenantB = "ten_01900000-0000-7000-8000-00000000000b"
	account = "acc_01900000-0000-7000-8000-0000000000a1"
	apiAud  = "inventory-web"
)

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// mint signs an access token (typ at+jwt, ES256) for the claims.
func mint(t testing.TB, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	return mintTyp(t, key, kid, "at+jwt", claims)
}

func mintTyp(t testing.TB, key *ecdsa.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func claimsFor(issuer string, now time.Time) map[string]any {
	return map[string]any{
		"iss": issuer, "sub": account, "aud": []string{apiAud}, "client_id": apiAud,
		"exp": now.Add(10 * time.Minute).Unix(), "iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(),
		"jti": "jti-1", "scope": "openid roles", "tenant_id": tenantA, "sid": "sid-1",
		"acr": "urn:iam:acr:pwd", "amr": []string{"pwd"},
		"roles": []string{"manager"}, "permissions": []string{"inventory:read", "inventory:write"},
	}
}

// fakeClock is a clock tests move by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// testIAM is a stand-in for the IAM's discovery, JWKS and introspection.
type testIAM struct {
	srv *httptest.Server
	URL string

	mu           sync.Mutex
	keys         map[string]*ecdsa.PrivateKey // kid → key, as published
	cacheControl string
	failJWKS     atomic.Bool
	discoverIss  string // overrides the issuer the discovery document names

	discoveryCalls, jwksCalls atomic.Int32
	introspect                http.HandlerFunc
	discovery                 http.HandlerFunc // replaces the discovery document when set
	rawJWKS                   func() []byte    // replaces the JWKS document when set
}

func newIAM(t testing.TB) *testIAM {
	t.Helper()
	i := &testIAM{keys: map[string]*ecdsa.PrivateKey{}, cacheControl: "public, max-age=300"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		i.discoveryCalls.Add(1)
		if i.discovery != nil {
			i.discovery(w, r)
			return
		}
		iss := i.URL
		if i.discoverIss != "" {
			iss = i.discoverIss
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "jwks_uri": i.URL + "/jwks", "introspection_endpoint": i.URL + "/introspect"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		i.jwksCalls.Add(1)
		if i.failJWKS.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		if i.rawJWKS != nil {
			_, _ = w.Write(i.rawJWKS())
			return
		}
		i.mu.Lock()
		set := jose.JSONWebKeySet{}
		for kid, k := range i.keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"})
		}
		cc := i.cacheControl
		i.mu.Unlock()
		if cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		if i.introspect == nil {
			http.Error(w, "not enabled", http.StatusForbidden)
			return
		}
		i.introspect(w, r)
	})
	i.srv = httptest.NewServer(mux)
	i.URL = i.srv.URL
	t.Cleanup(i.srv.Close)
	return i
}

// publish adds a key to the JWKS and returns it.
func (i *testIAM) publish(t testing.TB, kid string) *ecdsa.PrivateKey {
	t.Helper()
	k := newKey(t)
	i.mu.Lock()
	i.keys[kid] = k
	i.mu.Unlock()
	return k
}

// nopTB lets examples use the test helpers: it fails by panicking.
type nopTB struct{ testing.TB }

func (nopTB) Helper()                        {}
func (nopTB) Fatal(args ...any)              { panic(args) }
func (nopTB) Fatalf(format string, _ ...any) { panic(format) }
