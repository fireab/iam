package iammw_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

func owner(id string) func(*http.Request) (string, error) {
	return func(*http.Request) (string, error) { return id, nil }
}

// serve runs one request through Authenticate and returns the status, the
// WWW-Authenticate header and the Principal the handler saw.
func serve(t *testing.T, v *iammw.Verifier, auth string, mws ...func(http.Handler) http.Handler) (int, string, *iammw.Principal) {
	t.Helper()
	var got *iammw.Principal
	var h http.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = iammw.PrincipalFrom(r.Context()) })
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	v.Authenticate(h).ServeHTTP(rec, req)
	return rec.Code, rec.Header().Get("WWW-Authenticate"), got
}

func TestNewValidatesConfig(t *testing.T) {
	iam := newIAM(t)
	ok := iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA)}
	cases := map[string]func(c *iammw.Config){
		"no issuer":              func(c *iammw.Config) { c.Issuer = "" },
		"no audience":            func(c *iammw.Config) { c.Audience = "" },
		"no tenant source":       func(c *iammw.Config) { c.TenantOf = nil },
		"both tenant sources":    func(c *iammw.Config) { c.AcceptAnyTenant = true },
		"skew above 60 s":        func(c *iammw.Config) { c.Skew = 61 * time.Second },
		"negative skew":          func(c *iammw.Config) { c.Skew = -time.Second },
		"realm with a quote":     func(c *iammw.Config) { c.Realm = `a"b` },
		"plain http issuer":      func(c *iammw.Config) { c.Issuer = "http://iam.example.com" },
		"issuer that is no URL":  func(c *iammw.Config) { c.Issuer = "iam" },
		"discovery names others": func(*iammw.Config) { iam.discoverIss = "https://someone-else.example.com" },
	}
	for name, mutate := range cases {
		c := ok
		mutate(&c)
		if _, err := iammw.New(context.Background(), c); err == nil {
			t.Errorf("%s: accepted", name)
		}
		iam.discoverIss = ""
	}
	// AcceptAnyTenant alone is fine.
	c := ok
	c.TenantOf, c.AcceptAnyTenant = nil, true
	if _, err := iammw.New(context.Background(), c); err != nil {
		t.Errorf("AcceptAnyTenant: %v", err)
	}
	// A static JWKS with no usable key is refused, not silently empty.
	if _, err := iammw.New(context.Background(), iammw.Config{Issuer: "x", Audience: "y", TenantOf: owner(tenantA), JWKS: &jose.JSONWebKeySet{}}); err == nil {
		t.Error("an empty static JWKS was accepted")
	}
}

func TestDiscoveryAndVerify(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Ready() || iam.discoveryCalls.Load() != 1 || iam.jwksCalls.Load() != 1 {
		t.Fatalf("ready %v, discovery %d, jwks %d", v.Ready(), iam.discoveryCalls.Load(), iam.jwksCalls.Load())
	}
	tok := mint(t, key, "k1", claimsFor(iam.URL, clock.Now()))
	code, _, p := serve(t, v, "Bearer "+tok)
	if code != 200 || p == nil || p.AccountID != account || p.TenantID != tenantA || !p.HasPermission("inventory:write") || !p.HasRole("manager") {
		t.Fatalf("status %d principal %+v", code, p)
	}
	if p.SessionID != "sid-1" || p.TokenID != "jti-1" || p.ACR != "urn:iam:acr:pwd" || len(p.Scopes) != 2 || p.ExpiresAt.Before(clock.Now()) {
		t.Fatalf("principal %+v", p)
	}
	// Many verifications, no more fetches: the keys are cached.
	for range 20 {
		serve(t, v, "Bearer "+tok)
	}
	if iam.jwksCalls.Load() != 1 {
		t.Fatalf("%d JWKS fetches for cached keys", iam.jwksCalls.Load())
	}
}

func TestUnknownKidRefetchIsRateLimited(t *testing.T) {
	iam := newIAM(t)
	k1 := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	// Key rotation: a new key is published; a token signed by it is accepted after one refetch.
	k2 := iam.publish(t, "k2")
	c := claimsFor(iam.URL, clock.Now())
	if code, _, _ := serve(t, v, "Bearer "+mint(t, k2, "k2", c)); code != 200 {
		t.Fatalf("a token of a newly published key: %d", code)
	}
	if n := iam.jwksCalls.Load(); n != 2 {
		t.Fatalf("%d fetches after the rotation, want 2", n)
	}
	// A stream of garbage kids must not become a stream of fetches.
	for i := range 50 {
		kid := "garbage-" + string(rune('a'+i%26))
		if code, www, _ := serve(t, v, "Bearer "+mint(t, k1, kid, c)); code != 401 || !strings.Contains(www, `error="invalid_token"`) {
			t.Fatalf("unknown kid: %d %q", code, www)
		}
	}
	if n := iam.jwksCalls.Load(); n != 2 {
		t.Fatalf("%d fetches for unknown kids inside a minute, want still 2", n)
	}
	clock.Advance(61 * time.Second)
	serve(t, v, "Bearer "+mint(t, k1, "garbage-z", c))
	if n := iam.jwksCalls.Load(); n != 3 {
		t.Fatalf("%d fetches after a minute, want 3", n)
	}
}

func TestKeepsKeysWhenRefetchFails(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	iam.failJWKS.Store(true)
	clock.Advance(30 * time.Minute) // beyond the cache lifetime
	c := claimsFor(iam.URL, clock.Now())
	tok := mint(t, key, "k1", c)
	for range 3 {
		if code, _, _ := serve(t, v, "Bearer "+tok); code != 200 {
			t.Fatalf("with the IAM down and stale keys: %d", code)
		}
		time.Sleep(20 * time.Millisecond) // let the background refresh fail
	}
	if iam.jwksCalls.Load() < 2 {
		t.Fatal("the stale keys were never refreshed")
	}
	if !v.Ready() {
		t.Fatal("the keys held were dropped")
	}
}

func TestStartsWithoutKeysAndRecovers(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	iam.failJWKS.Store(true)
	clock := newClock()
	var logs strings.Builder
	v, err := iammw.New(context.Background(), iammw.Config{
		Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now,
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("an IAM that is down at start-up must not stop the service: %v", err)
	}
	tok := mint(t, key, "k1", claimsFor(iam.URL, clock.Now()))
	code, www, p := serve(t, v, "Bearer "+tok)
	if code != 503 || p != nil || strings.Contains(www, "invalid_token") || v.Ready() {
		t.Fatalf("without keys: %d %q ready=%v", code, www, v.Ready())
	}
	if strings.Contains(logs.String(), tok) {
		t.Fatal("the token is in the logs")
	}
	iam.failJWKS.Store(false)
	clock.Advance(6 * time.Second)
	if code, _, _ := serve(t, v, "Bearer "+tok); code != 200 {
		t.Fatalf("after the IAM came back: %d", code)
	}
}

func TestTenantRule(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	tok := mint(t, key, "k1", claimsFor(iam.URL, clock.Now()))
	mk := func(f func(*http.Request) (string, error), anyTenant bool) *iammw.Verifier {
		v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: f, AcceptAnyTenant: anyTenant, Clock: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cases := []struct {
		name string
		v    *iammw.Verifier
		want int
	}{
		{"same tenant", mk(owner(tenantA), false), 200},
		{"another tenant", mk(owner(tenantB), false), 403},
		{"no owner", mk(owner(""), false), 403},
		{"not found", mk(func(*http.Request) (string, error) { return "", iammw.ErrNotFound }, false), 404},
		{"wrapped not found", mk(func(*http.Request) (string, error) { return "", errors.Join(errors.New("db"), iammw.ErrNotFound) }, false), 404},
		{"lookup failed", mk(func(*http.Request) (string, error) { return "", errors.New("db down") }, false), 500},
		{"accept any tenant", mk(nil, true), 200},
	}
	for _, c := range cases {
		code, www, p := serve(t, c.v, "Bearer "+tok)
		if code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
		if c.want == 403 && !strings.Contains(www, `error="insufficient_scope"`) {
			t.Errorf("%s: WWW-Authenticate %q", c.name, www)
		}
		if c.want != 200 && p != nil {
			t.Errorf("%s: the handler ran", c.name)
		}
	}
}

func TestRequire(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	tok := "Bearer " + mint(t, key, "k1", claimsFor(iam.URL, clock.Now()))
	mfa := claimsFor(iam.URL, clock.Now())
	mfa["acr"] = iammw.ACRMFA
	tokMFA := "Bearer " + mint(t, key, "k1", mfa)

	if code, _, _ := serve(t, v, tok, v.RequirePermission("inventory:write")); code != 200 {
		t.Errorf("held permission: %d", code)
	}
	if code, www, _ := serve(t, v, tok, v.RequirePermission("inventory:admin")); code != 403 || !strings.Contains(www, "insufficient_scope") {
		t.Errorf("missing permission: %d %q", code, www)
	}
	if code, _, _ := serve(t, v, tok, v.RequireRole("manager")); code != 200 {
		t.Errorf("held role: %d", code)
	}
	if code, _, _ := serve(t, v, tok, v.RequireRole("auditor")); code != 403 {
		t.Errorf("missing role: %d", code)
	}
	code, www, _ := serve(t, v, tok, v.RequireACR(iammw.ACRMFA))
	if code != 401 || !strings.Contains(www, `error="insufficient_user_authentication"`) || !strings.Contains(www, `acr_values="urn:iam:acr:mfa"`) {
		t.Errorf("assurance too low: %d %q", code, www)
	}
	if code, _, _ := serve(t, v, tokMFA, v.RequireACR(iammw.ACRMFA)); code != 200 {
		t.Errorf("assurance met: %d", code)
	}
	// Everything set must hold, and the stages answer in the contract's order.
	if code, _, _ := serve(t, v, tokMFA, v.Require(iammw.Need{Permission: "inventory:read", Role: "manager", ACR: iammw.ACRMFA})); code != 200 {
		t.Errorf("all needs met: %d", code)
	}
	if code, _, _ := serve(t, v, tok, v.Require(iammw.Need{Permission: "inventory:admin", ACR: iammw.ACRMFA})); code != 403 {
		t.Errorf("permission is decided before assurance: %d", code)
	}
	// A token with an acr this version does not know never satisfies a need.
	odd := claimsFor(iam.URL, clock.Now())
	odd["acr"] = "urn:example:acr:custom"
	if code, _, _ := serve(t, v, "Bearer "+mint(t, key, "k1", odd), v.RequireACR(iammw.ACRPassword)); code != 401 {
		t.Errorf("unknown acr: %d", code)
	}
	// Require without Authenticate never lets a request through.
	rec := httptest.NewRecorder()
	v.RequirePermission("x")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("ran") })).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 500 {
		t.Errorf("Require alone: %d", rec.Code)
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown acr was accepted at start-up")
		}
	}()
	v.RequireACR("urn:nope")
}

func TestAuthorizationHeader(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now, Realm: "inventory"})
	if err != nil {
		t.Fatal(err)
	}
	tok := mint(t, key, "k1", claimsFor(iam.URL, clock.Now()))
	for _, c := range []struct {
		name, header string
		want         int
		wantErr      bool
	}{
		{"bearer", "Bearer " + tok, 200, false},
		{"lowercase scheme", "bearer " + tok, 200, false},
		{"two spaces", "Bearer  " + tok, 200, false},
		{"none", "", 401, false},
		{"basic", "Basic dXNlcjpwYXNz", 401, false},
		{"bearer alone", "Bearer", 401, false},
		{"token with a space", "Bearer " + tok + " x", 401, true},
		{"garbage", "Bearer not-a-token", 401, true},
	} {
		code, www, _ := serve(t, v, c.header)
		if code != c.want || strings.Contains(www, "error=") != c.wantErr || (c.want == 401 && !strings.HasPrefix(www, `Bearer realm="inventory"`)) {
			t.Errorf("%s: %d %q", c.name, code, www)
		}
	}
	// Two Authorization headers are one too many.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Add("Authorization", "Bearer "+tok)
	req.Header.Add("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	v.Authenticate(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("ran") })).ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Errorf("two headers: %d", rec.Code)
	}
	// A token in the query string is never read.
	req = httptest.NewRequest(http.MethodGet, "/?access_token="+tok, nil)
	rec = httptest.NewRecorder()
	v.Authenticate(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("ran") })).ServeHTTP(rec, req)
	if rec.Code != 401 || strings.Contains(rec.Header().Get("WWW-Authenticate"), "error=") {
		t.Errorf("query token: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func TestVerifyReportsReasons(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now, MaxTokenSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	reason := func(tok string) (iammw.Reason, string) {
		_, err := v.Verify(context.Background(), tok)
		var e *iammw.Error
		if !errors.As(err, &e) {
			t.Fatalf("not an *Error: %v", err)
		}
		if strings.Contains(e.Error(), tok) && tok != "" {
			t.Fatal("the error text holds the token")
		}
		return e.Reason, e.TokenID
	}
	c := claimsFor(iam.URL, clock.Now())
	c["exp"] = clock.Now().Add(-5 * time.Minute).Unix()
	if r, id := reason(mint(t, key, "k1", c)); r != iammw.ReasonExpired || id != "jti-1" {
		t.Errorf("expired: %s %q", r, id)
	}
	c = claimsFor(iam.URL, clock.Now())
	c["aud"] = "other"
	if r, _ := reason(mint(t, key, "k1", c)); r != iammw.ReasonAudience {
		t.Errorf("audience: %s", r)
	}
	c = claimsFor(iam.URL, clock.Now())
	c["tenant_id"] = 7
	if r, _ := reason(mint(t, key, "k1", c)); r != iammw.ReasonTenantClaim {
		t.Errorf("tenant: %s", r)
	}
	c = claimsFor(iam.URL, clock.Now())
	c["nbf"] = "soon"
	if r, _ := reason(mint(t, key, "k1", c)); r != iammw.ReasonClaims {
		t.Errorf("nbf type: %s", r)
	}
	c = claimsFor(iam.URL, clock.Now())
	c["blob"] = strings.Repeat("x", 5000)
	if r, _ := reason(mint(t, key, "k1", c)); r != iammw.ReasonMalformed {
		t.Errorf("oversize token: %s", r)
	}
	c = claimsFor(iam.URL, clock.Now())
	c["permissions"] = "inventory:write" // not an array: grants nothing, token still valid
	p, err := v.Verify(context.Background(), mint(t, key, "k1", c))
	if err != nil || p.HasPermission("inventory:write") || len(p.Permissions) != 0 {
		t.Errorf("permissions as a string: %+v %v", p, err)
	}
}

func TestValidTenantID(t *testing.T) {
	for id, want := range map[string]bool{
		tenantA: true, tenantB: true,
		"": false, "ten_": false, "acme": false, "TEN_01900000-0000-7000-8000-00000000000a": false,
		"ten_01900000-0000-7000-8000-00000000000A": false, tenantA + " ": false, tenantA + "\n": false,
		"01900000-0000-7000-8000-00000000000a": false, "ten_01900000000070008000-00000000000a": false,
	} {
		if iammw.ValidTenantID(id) != want {
			t.Errorf("ValidTenantID(%q) = %v", id, !want)
		}
	}
}
