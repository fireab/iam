package iammw_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

// exampleAPI builds a verifier with fixed keys, so the examples run without
// an IAM. A real service leaves JWKS out: the verifier then reads the
// issuer's discovery document and keys itself.
func exampleAPI() (*iammw.Verifier, string) {
	key := newKey(nopTB{})
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	v, err := iammw.New(context.Background(), iammw.Config{
		Issuer:   "https://iam.example.com",
		Audience: "inventory-web",
		// The Tenant that owns the data of the request: from the route here.
		TenantOf: func(r *http.Request) (string, error) { return r.PathValue("tenant"), nil },
		JWKS:     &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}},
		Clock:    func() time.Time { return now },
	})
	if err != nil {
		panic(err)
	}
	claims := claimsFor("https://iam.example.com", now)
	claims["permissions"] = []string{"inventory:read"}
	return v, "Bearer " + mint(nopTB{}, key, "k1", claims)
}

// A service puts Authenticate in front of its routes and names the
// Permission each endpoint needs. Authenticate has the shape
// func(http.Handler) http.Handler, so with chi it is r.Use(v.Authenticate).
func ExampleVerifier_Authenticate() {
	v, token := exampleAPI()

	mux := http.NewServeMux()
	list := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := iammw.PrincipalFrom(r.Context()) // never nil behind Authenticate
		_, _ = fmt.Fprintf(w, "items of %s for %s", p.TenantID, p.AccountID)
	})
	mux.Handle("GET /t/{tenant}/items", v.Authenticate(v.RequirePermission("inventory:read")(list)))
	mux.Handle("POST /t/{tenant}/items", v.Authenticate(v.RequirePermission("inventory:write")(list)))

	call := func(method, path, auth string) {
		req := httptest.NewRequest(method, path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		fmt.Println(strings.TrimSpace(fmt.Sprint(rec.Code, " ", rec.Header().Get("WWW-Authenticate"))))
	}
	const own = "/t/ten_01900000-0000-7000-8000-00000000000a/items"
	const other = "/t/ten_01900000-0000-7000-8000-00000000000b/items"
	call("GET", own, token)   // a token of this Tenant with the Permission
	call("POST", own, token)  // the Permission is missing
	call("GET", other, token) // the data belongs to another Tenant
	call("GET", own, "")      // no credentials
	call("GET", own, "Bearer not-a-token")
	// Output:
	// 200
	// 403 Bearer realm="api", error="insufficient_scope"
	// 403 Bearer realm="api", error="insufficient_scope"
	// 401 Bearer realm="api"
	// 401 Bearer realm="api", error="invalid_token"
}

// Require combines what an endpoint needs; the answers come in the
// contract's order: Permission and Role first, then the strength of the login.
func ExampleVerifier_Require() {
	v, token := exampleAPI()
	mux := http.NewServeMux()
	mux.Handle("GET /t/{tenant}/items", v.Authenticate(v.Require(iammw.Need{Permission: "inventory:read", ACR: iammw.ACRMFA})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))))

	req := httptest.NewRequest("GET", "/t/ten_01900000-0000-7000-8000-00000000000a/items", nil)
	req.Header.Set("Authorization", token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	// The token is a password login: the Client is told to step up.
	fmt.Println(rec.Code, rec.Header().Get("WWW-Authenticate"))
	// Output: 401 Bearer realm="api", error="insufficient_user_authentication", acr_values="urn:iam:acr:mfa"
}

// A service that receives webhooks verifies each delivery and ignores a
// repeated event ID.
func ExampleVerifyWebhook() {
	seen := iammw.NewDeduper()
	handler := func(w http.ResponseWriter, r *http.Request) {
		ev, err := iammw.VerifyWebhook("whsec_0123456789abcdef", r)
		if err != nil {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		if !seen.FirstSeen(ev.ID, 72*time.Hour) { // delivery is at least once
			w.WriteHeader(http.StatusOK)
			return
		}
		// ... queue ev.Body for asynchronous processing, answer fast.
		w.WriteHeader(http.StatusNoContent)
	}
	req := signedWebhook("whsec_0123456789abcdef", time.Now(), `{"id":"evt_01","type":"membership.created"}`)
	rec := httptest.NewRecorder()
	handler(rec, req)
	fmt.Println(rec.Code)
	// Output: 204
}
