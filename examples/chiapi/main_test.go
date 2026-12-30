package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

const (
	issuer  = "https://iam.example.test"
	tenantA = "ten_01900000-0000-7000-8000-00000000000a"
	tenantB = "ten_01900000-0000-7000-8000-00000000000b"
)

// TestRouter runs the example API: a token of the Tenant in the route with
// the right Permission is served, everything else is refused.
func TestRouter(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	v, err := iammw.New(context.Background(), iammw.Config{
		Issuer: issuer, Audience: "inventory-web",
		TenantOf: tenantOf, // the very function main uses
		JWKS:     &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "ES256", Use: "sig"}}},
		Clock:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	token := func(tenant string, perms ...string) string {
		payload, _ := json.Marshal(map[string]any{
			"iss": issuer, "sub": "acc_01900000-0000-7000-8000-0000000000a1", "aud": []string{"inventory-web"}, "client_id": "inventory-web",
			"exp": now.Add(10 * time.Minute).Unix(), "iat": now.Unix(), "jti": "j", "tenant_id": tenant, "permissions": perms,
		})
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := jws.CompactSerialize()
		return s
	}
	h := Router(v)
	call := func(method, path, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, c := range []struct {
		name, method, path, tok string
		want                    int
	}{
		{"read with the permission", "GET", "/t/" + tenantA + "/items", token(tenantA, "inventory:read"), 200},
		{"write with the permission", "POST", "/t/" + tenantA + "/items", token(tenantA, "inventory:write"), 201},
		{"write with only read", "POST", "/t/" + tenantA + "/items", token(tenantA, "inventory:read"), 403},
		{"another Tenant's route", "GET", "/t/" + tenantB + "/items", token(tenantA, "inventory:read"), 403},
		{"no token", "GET", "/t/" + tenantA + "/items", "", 401},
		{"a bad token", "GET", "/t/" + tenantA + "/items", "nonsense", 401},
	} {
		if rec := call(c.method, c.path, c.tok); rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, rec.Code, c.want)
		}
	}
	if rec := call("GET", "/healthz", ""); rec.Code != 200 {
		t.Errorf("healthz: %d", rec.Code)
	}
}
