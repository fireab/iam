package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/token"
	"github.com/fireab/iam/sdk/go/iammw"
)

// TestMiddlewareAcceptsRealTokens runs tokens issued by this IAM (a real
// code exchange against PostgreSQL and Redis, signed with the IAM's key)
// through sdk/go/iammw, which discovers the issuer and its keys over HTTPS
// like a service would. It is the check of the resource-server contract
// against what the IAM really issues (docs/13, 123ru7v3cj9).
func TestMiddlewareAcceptsRealTokens(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.newAPI(t, true, false) // a confidential Client with introspection enabled
	b := e.browser(t)
	tr := a.signIn(t, b)

	verifier := func(tenant string, introspect bool) *iammw.Verifier {
		t.Helper()
		cfg := iammw.Config{
			Issuer: e.srv.URL, Audience: a.id, HTTPClient: e.srv.Client(),
			TenantOf: func(*http.Request) (string, error) { return tenant, nil },
		}
		if introspect {
			cfg.Introspection = &iammw.Introspection{Auth: iammw.ClientSecretPost(a.id, a.secret)}
		}
		v, err := iammw.New(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !v.Ready() {
			t.Fatal("no keys from the real IAM")
		}
		return v
	}
	call := func(v *iammw.Verifier, accessToken string) (int, string, *iammw.Principal) {
		t.Helper()
		var got *iammw.Principal
		h := v.Authenticate(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = iammw.PrincipalFrom(r.Context()) }))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+accessToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Header().Get("WWW-Authenticate"), got
	}
	own := token.TenantClaim(e.tenantID)

	// A real access token: every rule of the contract holds.
	code, www, p := call(verifier(own, false), tr.AccessToken)
	if code != http.StatusOK || p == nil {
		t.Fatalf("a real access token: %d %q", code, www)
	}
	if p.AccountID != identity.Subject(e.acct.ID) || p.TenantID != own || p.ClientID != a.id || p.SessionID == "" ||
		p.ACR != token.ACRPassword || len(p.AMR) != 1 || p.AMR[0] != "pwd" || p.TokenID == "" || p.ExpiresAt.IsZero() {
		t.Fatalf("principal %+v", p)
	}
	// The Tenant rule against a real token: another Tenant is refused.
	if code, www, p := call(verifier(token.TenantClaim(uuid.New()), false), tr.AccessToken); code != http.StatusForbidden || p != nil ||
		!strings.Contains(www, `error="insufficient_scope"`) {
		t.Fatalf("a token of another Tenant: %d %q", code, www)
	}
	// An ID token is not an access token, whatever else is right about it.
	if code, www, _ := call(verifier(own, false), tr.IDToken); code != http.StatusUnauthorized || !strings.Contains(www, `error="invalid_token"`) {
		t.Fatalf("an ID token: %d %q", code, www)
	}
	// Nor is a refresh token.
	if code, _, _ := call(verifier(own, false), tr.RefreshToken); code != http.StatusUnauthorized {
		t.Fatalf("a refresh token: %d", code)
	}
	// Another Client's audience: the same token is for someone else.
	other := iammw.Config{Issuer: e.srv.URL, Audience: "another-api", HTTPClient: e.srv.Client(), AcceptAnyTenant: true}
	ov, err := iammw.New(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := call(ov, tr.AccessToken); code != http.StatusUnauthorized {
		t.Fatalf("a token for another audience: %d", code)
	}

	// Introspection mode against the real endpoint: active while the Grant
	// lives; after the Client revokes it, the signature still verifies (until
	// exp) but the IAM says the token is inactive.
	vi := verifier(own, true)
	if code, www, _ := call(vi, tr.AccessToken); code != http.StatusOK {
		t.Fatalf("introspection of a live token: %d %q", code, www)
	}
	a.revoke(t, tr.RefreshToken)
	if code, _, _ := call(verifier(own, false), tr.AccessToken); code != http.StatusOK {
		t.Fatalf("without introspection a revoked token still verifies until exp: %d", code)
	}
	if code, www, _ := call(vi, tr.AccessToken); code != http.StatusUnauthorized || !strings.Contains(www, `error="invalid_token"`) {
		t.Fatalf("introspection of a revoked token: %d %q", code, www)
	}
	// Introspection with the wrong secret is a failure of the check: 503.
	bad := iammw.Config{
		Issuer: e.srv.URL, Audience: a.id, HTTPClient: e.srv.Client(), AcceptAnyTenant: true,
		Introspection: &iammw.Introspection{Auth: iammw.ClientSecretPost(a.id, "wrong")},
	}
	bv, err := iammw.New(context.Background(), bad)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, p := call(bv, tr.AccessToken); code != http.StatusServiceUnavailable || p != nil {
		t.Fatalf("introspection refused to this API: %d", code)
	}
}
