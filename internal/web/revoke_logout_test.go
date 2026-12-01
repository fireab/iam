package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
	"github.com/fireab/iam/internal/web"
)

func (b *browser) revoke(t *testing.T, clientID, tok, hint string) int {
	t.Helper()
	form := url.Values{"token": {tok}, "client_id": {clientID}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	req, _ := http.NewRequest("POST", b.e.srv.URL+oidcprovider.RevokePath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (e *env) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	ctx := context.Background()
	var n int
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) }); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRevokeRefreshToken(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	first := b.exchange(t, b.code(t, "openid email offline_access"))
	second := b.refresh(t, first.RefreshToken)
	if second.status != http.StatusOK {
		t.Fatalf("refresh = %+v", second)
	}

	// Another Client cannot revoke it: 200 (RFC 7009 §2.2), nothing happens.
	other := e.otherClient(t)
	if s := b.revoke(t, other, second.RefreshToken, "refresh_token"); s != http.StatusOK {
		t.Fatalf("other client's revoke = %d", s)
	}
	if r := b.refresh(t, second.RefreshToken); r.status != http.StatusOK {
		t.Fatalf("token revoked by another client: %+v", r)
	} else {
		second = r
	}

	// Its own Client revokes it: the whole family goes.
	if s := b.revoke(t, e.clientID, second.RefreshToken, ""); s != http.StatusOK {
		t.Fatalf("revoke = %d", s)
	}
	if r := b.refresh(t, second.RefreshToken); r.Error != "invalid_grant" {
		t.Fatalf("revoked token still works: %+v", r)
	}
	if n := e.count(t, `SELECT count(*) FROM grants WHERE revoked_reason = 'revoked_by_client'`); n != 1 {
		t.Errorf("%d grants revoked by the client, want 1", n)
	}
	if n := e.count(t, `SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL`); n != 0 {
		t.Errorf("%d live refresh tokens left in the family", n)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'token.revoked'`); n != 1 {
		t.Errorf("%d token.revoked audit events", n)
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'grant.revoked'`); n != 1 {
		t.Errorf("%d grant.revoked outbox events", n)
	}
	// Access tokens and unknown tokens: accepted, nothing to do.
	if s := b.revoke(t, e.clientID, second.AccessToken, "access_token"); s != http.StatusOK {
		t.Errorf("access token revoke = %d", s)
	}
	if s := b.revoke(t, e.clientID, "rt1.not-a-real-token", ""); s != http.StatusOK {
		t.Errorf("unknown token revoke = %d", s)
	}
	// Signing in to the Client again (same browser session) works: the
	// revoked Grant is renewed.
	again := b.exchange(t, b.code(t, "openid email offline_access"))
	if again.status != http.StatusOK || again.RefreshToken == "" {
		t.Fatalf("new sign-in after revocation: %+v", again)
	}
	if r := b.refresh(t, again.RefreshToken); r.status != http.StatusOK {
		t.Fatalf("refresh after renewed grant: %+v", r)
	}
}

func (b *browser) logout(t *testing.T, q url.Values) response {
	t.Helper()
	return b.do(t, "GET", oidcprovider.LogoutPath+"?"+q.Encode(), nil, nil)
}

func TestLogout(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	tr := b.exchange(t, b.code(t, "openid email offline_access"))

	// Refusals go to the HTML error page, never to the requested URI:
	// without id_token_hint, and with an unregistered post-logout URI.
	for name, q := range map[string]url.Values{
		"no hint":          {"post_logout_redirect_uri": {postLogoutURI}, "client_id": {e.clientID}},
		"unregistered uri": {"id_token_hint": {tr.IDToken}, "post_logout_redirect_uri": {"https://evil.example.com/"}},
	} {
		r := b.logout(t, q)
		if r.status != http.StatusSeeOther || r.header.Get("Location") != oidcprovider.LoggedOutPath+"?error=1" {
			t.Fatalf("%s: %d %s", name, r.status, r.header.Get("Location"))
		}
	}
	if p := b.do(t, "GET", oidcprovider.LoggedOutPath+"?error=1", nil, nil); p.status != http.StatusBadRequest ||
		!strings.Contains(p.body, "could not be completed") || !strings.Contains(p.header.Get("Content-Type"), "text/html") {
		t.Fatalf("logout error page = %d %s", p.status, p.header.Get("Content-Type"))
	}
	if n := e.count(t, `SELECT count(*) FROM iam_sessions WHERE status = 'active'`); n != 1 {
		t.Fatalf("%d active sessions after refused logouts, want 1", n)
	}

	r := b.logout(t, url.Values{"id_token_hint": {tr.IDToken}, "post_logout_redirect_uri": {postLogoutURI}, "state": {"bye"}})
	loc, _ := url.Parse(r.header.Get("Location"))
	if r.status != http.StatusFound || loc == nil || loc.Host+loc.Path != "localhost:3000/signed-out" || loc.Query().Get("state") != "bye" {
		t.Fatalf("logout = %d %s", r.status, r.header.Get("Location"))
	}
	cleared := false
	for _, c := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, session.CookieName+"=;") && strings.Contains(c, "Max-Age=0") {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("session cookie not cleared: %v", r.header.Values("Set-Cookie"))
	}

	// The session, its Grants and refresh tokens are gone.
	if n := e.count(t, `SELECT count(*) FROM iam_sessions WHERE status = 'revoked' AND revoked_reason = 'logout'`); n != 1 {
		t.Errorf("%d sessions ended by logout", n)
	}
	if rr := b.refresh(t, tr.RefreshToken); rr.Error != "invalid_grant" {
		t.Errorf("refresh after logout: %+v", rr)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'session.revoked'`); n != 1 {
		t.Errorf("%d session.revoked audit events", n)
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type IN ('session.revoked', 'grant.revoked')`); n != 2 {
		t.Errorf("%d session/grant revoked outbox events, want 2", n)
	}
	// A code issued before the logout is worthless after it.
	// (Issue one with a second browser session, log that session out, then
	// redeem.)
	b2 := e.browser(t)
	id2 := b2.start(t, url.Values{"scope": {"openid email"}})
	pw2 := b2.toPassword(t, id2, userEmail)
	ok2 := b2.submitPassword(t, id2, pw2, userEmail, userPassword)
	cb2 := b2.do(t, "GET", ok2.header.Get("Location"), nil, nil)
	loc2, _ := url.Parse(cb2.header.Get("Location"))
	tr2 := b2.exchange(t, b2.code(t, "openid email"))
	late := loc2.Query().Get("code")
	b2.logout(t, url.Values{"id_token_hint": {tr2.IDToken}})
	if r := b2.exchange(t, late); r.status == http.StatusOK {
		t.Fatal("a code issued before logout was exchanged after it")
	}

	// The next authorize asks for credentials again.
	id := b.start(t, nil)
	if p := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil); p.status != http.StatusOK || !strings.Contains(p.body, `name="identifier"`) {
		t.Fatalf("authorize after logout = %d, want the login form", p.status)
	}
}

func TestLogoutFromAnotherBrowser(t *testing.T) {
	e := newEnv(t, fastArgon2)
	victim := e.browser(t)
	tr := victim.exchange(t, victim.code(t, "openid email"))
	_, id := e.verify(t, tr.IDToken)

	// An expired ID token alone does not end a session in another browser.
	stale := e.mint(t, token.TypeJWT, map[string]any{
		"iss": e.srv.URL, "sub": id["sub"], "aud": id["aud"], "azp": e.clientID, "sid": id["sid"],
		"iat": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(-50 * time.Minute).Unix(),
	})
	other := e.browser(t)
	other.logout(t, url.Values{"id_token_hint": {stale}})
	if n := e.count(t, `SELECT count(*) FROM iam_sessions WHERE status = 'active'`); n != 1 {
		t.Fatalf("a stale hint from another browser ended the session (%d active)", n)
	}
	// A current one (the Client's own logout from a back end) does.
	if r := other.logout(t, url.Values{"id_token_hint": {tr.IDToken}}); r.status != http.StatusFound {
		t.Fatalf("logout with a current hint = %d", r.status)
	}
	if n := e.count(t, `SELECT count(*) FROM iam_sessions WHERE status = 'active'`); n != 0 {
		t.Fatalf("%d active sessions after a current hint", n)
	}
}

func TestLogoutDefaultLanding(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	tr := b.exchange(t, b.code(t, "openid email"))
	r := b.logout(t, url.Values{"id_token_hint": {tr.IDToken}})
	if r.status != http.StatusFound || r.header.Get("Location") != oidcprovider.LoggedOutPath {
		t.Fatalf("logout without a redirect URI = %d %s", r.status, r.header.Get("Location"))
	}
	page := b.do(t, "GET", oidcprovider.LoggedOutPath, nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, "You are signed out") {
		t.Fatalf("signed-out page = %d", page.status)
	}
}
