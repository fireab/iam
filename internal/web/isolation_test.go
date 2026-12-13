package web_test

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fireab/iam/internal/token"
)

// The token layer of the cross-tenant isolation suite (internal/isolation,
// README.md there): no request obtains tokens for a Tenant the Account or
// the Client may not use. Fixture: newChooserEnv (the Account is a Member
// of Login, Beta and Gamma, not Delta; the Platform Client is enabled in
// Login and Beta only; a Tenant Client of Login).

// deniedAtLogin signs in with extra authorize parameters and expects the
// browser back at the Client with access_denied, and no code.
func deniedAtLogin(t *testing.T, b *browser, extra url.Values) {
	t.Helper()
	_, done := b.passwordLogin(t, extra)
	loc, err := url.Parse(done.header.Get("Location"))
	if done.status != http.StatusSeeOther || err != nil || loc.Query().Get("error") != "access_denied" || loc.Query().Has("code") {
		t.Fatalf("%v: %d %s, want access_denied at the Client", extra, done.status, done.header.Get("Location"))
	}
}

// codeFrom returns the code in the callback's redirect to the Client.
func codeFrom(t *testing.T, cb response) string {
	t.Helper()
	loc, err := url.Parse(cb.header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("no code: %d %s (%v)", cb.status, cb.header.Get("Location"), err)
	}
	return loc.Query().Get("code")
}

// TestIsolationTenantParam: a tenant parameter naming a Tenant without a
// Membership, or one that has not enabled the Client, is refused the same
// way as a Tenant that does not exist.
func TestIsolationTenantParam(t *testing.T) {
	ce := newChooserEnv(t)
	for _, tenant := range []string{"delta", ce.delta.ID.String(), token.TenantClaim(ce.delta.ID), "gamma", "no-such-tenant"} {
		deniedAtLogin(t, ce.browser(t), url.Values{"tenant": {tenant}})
	}
	// Control: the same request for a Tenant that qualifies gets a code.
	_, done := ce.browser(t).passwordLogin(t, url.Values{"tenant": {"beta"}})
	if done.status != http.StatusSeeOther || !strings.Contains(done.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("control tenant=beta = %d %s", done.status, done.header.Get("Location"))
	}
}

// TestIsolationTenantClient: a Tenant Client of Login cannot be used in
// Beta, though the Account is a Member there.
func TestIsolationTenantClient(t *testing.T) {
	ce := newChooserEnv(t)
	ce.clientID = ce.tenantClient
	deniedAtLogin(t, ce.browser(t), url.Values{"tenant": {"beta"}})
	// In its own Tenant it works (the refusal above is the Tenant's).
	_, done := ce.browser(t).passwordLogin(t, url.Values{"tenant": {"login"}})
	if done.status != http.StatusSeeOther || !strings.Contains(done.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("tenant client in its own tenant = %d %s", done.status, done.header.Get("Location"))
	}
}

// TestIsolationCodeAndRefresh: a code is bound to the Tenant it was issued
// in and is used once; a refresh token stays in its Grant's Tenant and is
// unknown when relabelled to another Tenant.
func TestIsolationCodeAndRefresh(t *testing.T) {
	ce := newChooserEnv(t)
	b := ce.browser(t)
	_, done := b.passwordLogin(t, url.Values{"tenant": {"beta"}, "scope": {"openid email offline_access"}})
	code := codeFrom(t, b.do(t, "GET", done.header.Get("Location"), nil, nil))
	exchange := func(extra url.Values) tokenResponse {
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {codeVerifier}}
		for k, v := range extra {
			form[k] = v
		}
		return b.token(t, form)
	}
	// Another Client presenting the code gets nothing (and uses it up, as
	// a wrong verifier would).
	if other, err := b.tokenAs(ce.tenantClient, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {codeVerifier}}); err != nil || other.status != http.StatusBadRequest || other.Error != "invalid_grant" {
		t.Fatalf("code at another client = %+v %v", other, err)
	}
	if again := exchange(nil); again.status != http.StatusBadRequest || again.Error != "invalid_grant" {
		t.Fatalf("code after another client tried it = %d %s", again.status, again.Error)
	}

	// A fresh code: a tenant parameter at the token endpoint changes
	// nothing, and the code works once.
	// (The browser is signed in now, so the login page goes straight on.)
	id := b.start(t, url.Values{"tenant": {"beta"}, "scope": {"openid email offline_access"}})
	reuse := b.do(t, "GET", "/login?authRequest="+id, nil, nil)
	code = codeFrom(t, b.do(t, "GET", reuse.header.Get("Location"), nil, nil))
	tr := exchange(url.Values{"tenant": {"login"}})
	if tr.status != http.StatusOK {
		t.Fatalf("exchange = %d %s", tr.status, tr.Error)
	}
	if _, at := ce.verify(t, tr.AccessToken); at["tenant_id"] != token.TenantClaim(ce.beta.ID) {
		t.Fatalf("tenant_id = %v, want Beta", at["tenant_id"])
	}
	if replay := exchange(url.Values{"tenant": {"login"}}); replay.status != http.StatusBadRequest || replay.Error != "invalid_grant" {
		t.Fatalf("code replay = %d %s", replay.status, replay.Error)
	}

	// The refresh token relabelled to Login is unknown there.
	parts := strings.Split(tr.RefreshToken, ".")
	parts[1] = base64URL(ce.login.ID[:])
	if forged := b.refresh(t, strings.Join(parts, ".")); forged.status != http.StatusBadRequest || forged.Error != "invalid_grant" {
		t.Fatalf("refresh token relabelled to another tenant = %d %s", forged.status, forged.Error)
	}
	if ok := b.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "tenant": {"login"}}); ok.status != http.StatusOK {
		t.Fatalf("own refresh = %d %s", ok.status, ok.Error)
	} else if _, at := ce.verify(t, ok.AccessToken); at["tenant_id"] != token.TenantClaim(ce.beta.ID) {
		t.Fatalf("refreshed tenant_id = %v, want Beta", at["tenant_id"])
	}
}

func base64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
