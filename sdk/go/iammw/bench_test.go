package iammw_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

func benchVerifier(b *testing.B) (*iammw.Verifier, string) {
	b.Helper()
	key := newKey(b)
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	v, err := iammw.New(context.Background(), iammw.Config{
		Issuer: "https://iam.example.com", Audience: apiAud, TenantOf: owner(tenantA),
		JWKS:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}},
		Clock: func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	return v, mint(b, key, "k1", claimsFor("https://iam.example.com", now))
}

// BenchmarkVerify is the cost of checking one token with the keys in memory:
// parsing, an ES256 signature check and the claim checks. The keys come from
// the cache, never from the network.
func BenchmarkVerify(b *testing.B) {
	v, tok := benchVerifier(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := v.Verify(context.Background(), tok); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAuthenticate is the whole middleware, request in, handler called.
func BenchmarkAuthenticate(b *testing.B) {
	v, tok := benchVerifier(b)
	h := v.Authenticate(v.RequirePermission("inventory:write")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			b.Fatal(rec.Code)
		}
	}
}

func BenchmarkAuthenticateParallel(b *testing.B) {
	v, tok := benchVerifier(b)
	h := v.Authenticate(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 200 {
				b.Fatal(rec.Code)
			}
		}
	})
}
