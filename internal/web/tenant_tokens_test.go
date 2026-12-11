package web_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/token"
)

// tokensAt follows a callback location and exchanges its code.
func (ce chooserEnv) tokensAt(t *testing.T, b *browser, callback string) tokenResponse {
	t.Helper()
	cb := b.do(t, "GET", callback, nil, nil)
	loc, _ := url.Parse(cb.header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code: %s", cb.header.Get("Location"))
	}
	tr := b.exchange(t, code)
	if tr.status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("token = %d %s", tr.status, tr.Error)
	}
	return tr
}

// checkTenant verifies that the access token, the ID token and userinfo all
// name the Tenant, and that the ID token carries its slug.
func (ce chooserEnv) checkTenant(t *testing.T, b *browser, tr tokenResponse, id uuid.UUID, slug string) (sid string) {
	t.Helper()
	want := token.TenantClaim(id)
	_, at := ce.verify(t, tr.AccessToken)
	_, idt := ce.verify(t, tr.IDToken)
	if at["tenant_id"] != want || idt["tenant_id"] != want || idt["tenant"] != slug {
		t.Fatalf("tenant claims: access %v, id %v/%v; want %s/%s", at["tenant_id"], idt["tenant_id"], idt["tenant"], want, slug)
	}
	if status, ui, _ := b.userinfo(t, "GET", tr.AccessToken); status != http.StatusOK || ui["tenant_id"] != want {
		t.Fatalf("userinfo = %d tenant_id %v, want %s", status, ui["tenant_id"], want)
	}
	s, _ := at["sid"].(string)
	return s
}

func (ce chooserEnv) setMembership(t *testing.T, tenantID uuid.UUID, status string) {
	t.Helper()
	if err := ce.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE memberships SET status = $3 WHERE tenant_id = $1 AND account_id = $2`, tenantID, ce.acct.ID, status)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// TestTenantBoundTokens (docs/03 §7, F4, F5): one IAM Session in two
// Tenants gives two Grants whose tokens carry different tenant_id; a
// refresh token stays in its Tenant and stops when the Membership does.
func TestTenantBoundTokens(t *testing.T) {
	ce := newChooserEnv(t)
	b := ce.browser(t)
	scope := url.Values{"scope": {"openid email offline_access"}}

	// Beta first, by the tenant parameter: no chooser.
	extra := url.Values{"tenant": {"beta"}}
	for k, v := range scope {
		extra[k] = v
	}
	_, done := b.passwordLogin(t, extra)
	if done.status != http.StatusSeeOther || !strings.Contains(done.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("login in beta = %d %s", done.status, done.header.Get("Location"))
	}
	beta := ce.tokensAt(t, b, done.header.Get("Location"))
	sidBeta := ce.checkTenant(t, b, beta, ce.beta.ID, "beta")

	// Then the Login Tenant in the same IAM Session (switch, no credentials).
	extra = url.Values{"tenant": {"login"}, "prompt": {"select_account"}}
	for k, v := range scope {
		extra[k] = v
	}
	id := b.start(t, extra)
	sw := b.do(t, "GET", "/login?authRequest="+id, nil, nil)
	if sw.status != http.StatusSeeOther || !strings.Contains(sw.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("switch = %d %s", sw.status, sw.header.Get("Location"))
	}
	login := ce.tokensAt(t, b, sw.header.Get("Location"))
	if sidLogin := ce.checkTenant(t, b, login, ce.login.ID, "login"); sidLogin != sidBeta || sidBeta == "" {
		t.Fatalf("sid %q and %q: want one IAM Session", sidBeta, sidLogin)
	}

	// A refresh stays in its Grant's Tenant: a tenant parameter is ignored,
	// and the token rewritten to name the other Tenant is unknown there.
	r := b.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {beta.RefreshToken}, "tenant": {"login"}})
	if r.status != http.StatusOK {
		t.Fatalf("refresh beta = %d %s", r.status, r.Error)
	}
	ce.checkTenant(t, b, r, ce.beta.ID, "beta")
	parts := strings.Split(r.RefreshToken, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString(ce.login.ID[:])
	if forged := b.refresh(t, strings.Join(parts, ".")); forged.status != http.StatusBadRequest || forged.Error != "invalid_grant" {
		t.Fatalf("beta refresh token relabelled as login = %d %s", forged.status, forged.Error)
	}

	// Suspended in Beta: its refresh is refused and nothing is rotated; the
	// Login Tenant's Grant is unaffected.
	ce.setMembership(t, ce.beta.ID, "suspended")
	if s := b.refresh(t, r.RefreshToken); s.status != http.StatusBadRequest || s.Error != "invalid_grant" {
		t.Fatalf("refresh after suspension = %d %s", s.status, s.Error)
	}
	l := b.refresh(t, login.RefreshToken)
	if l.status != http.StatusOK {
		t.Fatalf("login tenant refresh while beta is suspended = %d %s", l.status, l.Error)
	}
	// Active again: the same token still works, so the refusal changed
	// nothing (no rotation, no reuse detection).
	ce.setMembership(t, ce.beta.ID, "active")
	a := b.refresh(t, r.RefreshToken)
	if a.status != http.StatusOK {
		t.Fatalf("refresh after reactivation = %d %s", a.status, a.Error)
	}

	// The Client disabled for Beta: refused as well.
	if err := ce.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE tenant_client_enablements SET enabled = false WHERE tenant_id = $1`, ce.beta.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if d := b.refresh(t, a.RefreshToken); d.status != http.StatusBadRequest || d.Error != "invalid_grant" {
		t.Fatalf("refresh with the client disabled for beta = %d %s", d.status, d.Error)
	}

	// Replay detection comes before the Tenant check: a used Beta token
	// presented while Beta is closed still revokes the IAM Session, so the
	// Login Tenant's Grant ends too. Its use is moved back past the 2 s
	// concurrency leeway.
	if err := ce.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE refresh_tokens SET used_at = used_at - interval '1 minute' WHERE used_at IS NOT NULL`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if rp := b.refresh(t, beta.RefreshToken); rp.status != http.StatusBadRequest || rp.Error != "invalid_grant" {
		t.Fatalf("replay = %d %s", rp.status, rp.Error)
	}
	if after := b.refresh(t, l.RefreshToken); after.status != http.StatusBadRequest || after.Error != "invalid_grant" {
		t.Fatalf("login tenant refresh after a replay in beta = %d %s, want the IAM Session revoked", after.status, after.Error)
	}
}
