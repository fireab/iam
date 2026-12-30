package iamtest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fireab/iam/sdk/go/iammw"
	"github.com/fireab/iam/sdk/go/iamtest"
)

func tenantFromPath(r *http.Request) (string, error) { return r.PathValue("tenant"), nil }

// get runs one request through the handler and returns the status.
func get(h http.Handler, path, token string) int {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestIssuerServesKeysToAVerifier(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	if !strings.HasPrefix(iss.URL(), "http://127.0.0.1:") || iss.Issuer() != iss.URL() {
		t.Fatalf("issuer URL %q", iss.URL())
	}
	v := iss.Verifier(t, iammw.Config{TenantOf: tenantFromPath})
	if !v.Ready() {
		t.Fatal("the verifier did not get the keys")
	}
	mux := http.NewServeMux()
	mux.Handle("GET /t/{tenant}/items", v.Authenticate(v.RequirePermission("inventory:write")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))))

	path := "/t/" + iamtest.TenantA + "/items"
	if code := get(mux, path, iss.Token()); code != 200 {
		t.Fatalf("a good token: %d", code)
	}
	if code := get(mux, path, iss.Token(iamtest.WithPermissions("inventory:read"))); code != 403 {
		t.Fatalf("without the permission: %d", code)
	}
	if code := get(mux, "/t/"+iamtest.TenantB+"/items", iss.Token()); code != 403 {
		t.Fatalf("another Tenant's data: %d", code)
	}
	if code := get(mux, path, iss.Bad(iamtest.Expired)); code != 401 {
		t.Fatalf("expired: %d", code)
	}
	if code := get(mux, path, iss.Bad(iamtest.ForeignTenant)); code != 403 {
		t.Fatalf("a foreign Tenant's token: %d", code)
	}
}

func TestIssuerKeyRotation(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	v := iss.Verifier(t, iammw.Config{AcceptAnyTenant: true})
	ok := func(tok string) bool {
		_, err := v.Verify(context.Background(), tok)
		return err == nil
	}
	old := iss.Token()
	kid := iss.Rotate() // a new key is published and signs from now on
	if kid == "" || iss.KeyID() != kid {
		t.Fatalf("rotated to %q, signing with %q", kid, iss.KeyID())
	}
	if !ok(iss.Token()) { // a token of the new key: the verifier refetches the keys
		t.Fatal("a token signed by the rotated-in key was refused")
	}
	if !ok(old) {
		t.Fatal("a token of the old key, still published, was refused")
	}
}

func TestIssuerIntrospectionAndRevocation(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	v := iss.Verifier(t, iammw.Config{
		AcceptAnyTenant: true,
		Introspection:   &iammw.Introspection{Auth: iammw.ClientSecretBasic(iss.Audience(), "secret"), Timeout: time.Second},
	})
	tok := iss.Token(iamtest.WithJTI("jti-revoke-me"), iamtest.WithPermissions("inventory:read"))
	p, err := v.Verify(context.Background(), tok)
	if err != nil || !p.HasPermission("inventory:read") || iss.IntrospectionCalls() != 1 {
		t.Fatalf("a live token: %+v %v calls=%d", p, err, iss.IntrospectionCalls())
	}
	iss.Revoke("jti-revoke-me")
	if _, err := v.Verify(context.Background(), tok); err == nil {
		t.Fatal("a revoked token was accepted in introspection mode")
	}
	// The introspection endpoint wants a client to authenticate.
	req := httptest.NewRequest(http.MethodPost, "/introspect", strings.NewReader("token="+tok))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	iss.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("introspection without client authentication: %d", rec.Code)
	}
	// Down: every endpoint is 503.
	iss.SetDown(true)
	for _, path := range []string{"/.well-known/openid-configuration", "/jwks"} {
		rec := httptest.NewRecorder()
		iss.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s while down: %d", path, rec.Code)
		}
	}
	iss.SetDown(false)
}

func TestMinterOptions(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	m := iamtest.NewMinter(iamtest.WithClock(func() time.Time { return at }), iamtest.WithAudience("api-x"),
		iamtest.WithIssuer("https://iam.test"), iamtest.WithTenants("ten_x", "ten_y"), iamtest.WithLifetime(time.Hour))
	if m.Audience() != "api-x" || m.Issuer() != "https://iam.test" || m.Tenant() != "ten_x" || m.ForeignTenant() != "ten_y" || !m.Now().Equal(at) {
		t.Fatal("accessors")
	}
	if m.Bad(iamtest.ForeignTenant) == m.Token() {
		t.Fatal("a foreign token equals a good one")
	}
	// Every option shows in the Principal the verifier builds from the token.
	set := jwksVerifier(t, m)
	p, err := set.Verify(context.Background(), m.Token(
		iamtest.WithAccount("acc_x"), iamtest.WithClientID("cli"), iamtest.WithAudiences("api-x", "other"), iamtest.WithRoles("a", "b"),
		iamtest.WithSession("sid-9"), iamtest.WithScopes("openid", "x"), iamtest.WithTenant(iamtest.TenantA),
		iamtest.WithClaim("employee_id", "E-1"), iamtest.WithoutClaim("auth_time"), iamtest.WithExpiresIn(30*time.Minute),
		iamtest.WithNotBefore(at.Add(-time.Hour)), iamtest.WithAMR("pwd", "sms"), iamtest.WithPermissions("p:q"), iamtest.WithJTI("j-1"), iamtest.WithACR(iamtest.ACRPhishingResistant)))
	if err != nil || p.AccountID != "acc_x" || p.ClientID != "cli" || p.SessionID != "sid-9" || p.TokenID != "j-1" || p.TenantID != iamtest.TenantA ||
		len(p.Scopes) != 2 || !p.HasRole("b") || !p.HasPermission("p:q") || !p.AuthTime.IsZero() || p.ACR != iamtest.ACRPhishingResistant ||
		!p.ExpiresAt.Equal(at.Add(30*time.Minute)) {
		t.Fatalf("%+v %v", p, err)
	}
	// A token without the roles scope has no authority claims.
	p, err = set.Verify(context.Background(), m.Token(iamtest.WithoutAuthority(), iamtest.WithTenant(iamtest.TenantA)))
	if err != nil || len(p.Permissions) != 0 || len(p.Roles) != 0 || len(p.Scopes) != 1 {
		t.Fatalf("without authority: %+v %v", p, err)
	}
	// An expired token via WithExpiresIn.
	if _, err := set.Verify(context.Background(), m.Token(iamtest.WithExpiresIn(-time.Hour), iamtest.WithTenant(iamtest.TenantA))); err == nil {
		t.Error("WithExpiresIn(-1h) is not expired")
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown defect did not panic")
		}
	}()
	m.Bad("nonsense")
}

func jwksVerifier(t *testing.T, m *iamtest.Minter) *iammw.Verifier {
	t.Helper()
	set := m.JWKS()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: m.Issuer(), Audience: m.Audience(), JWKS: &set, AcceptAnyTenant: true, Clock: m.Now})
	if err != nil {
		t.Fatal(err)
	}
	return v
}
