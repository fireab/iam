package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// chooserEnv turns the test env's Client into a Platform Client enabled in
// the login Tenant ("Login") and in Beta, where the Account is also an
// active Member. The Account is a Member of Gamma too, which has not
// enabled the Client, and Delta exists without the Account.
type chooserEnv struct {
	*env
	login, beta, gamma, delta tenancy.Tenant
	tenantClient              string // newEnv's Client: a Tenant Client of Login
}

func newChooserEnv(t *testing.T) chooserEnv {
	t.Helper()
	e := newEnv(t, fastArgon2)
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}
	ce := chooserEnv{env: e}
	platformID := "platform-" + uuid.NewString()[:8]
	err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		if ce.login, err = tenancy.GetBySlug(ctx, tx, "login"); err != nil {
			return err
		}
		for slug, ten := range map[string]*tenancy.Tenant{"beta": &ce.beta, "gamma": &ce.gamma, "delta": &ce.delta} {
			if *ten, err = tenancy.CreateTenant(ctx, tx, slug, strings.ToUpper(slug[:1])+slug[1:], system); err != nil {
				return err
			}
		}
		for _, ten := range []uuid.UUID{ce.beta.ID, ce.gamma.ID} {
			if err := addMember(ctx, tx, ten, e.acct.ID); err != nil {
				return err
			}
		}
		c, _, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: platformID, Name: "Platform SPA", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			Development: true, FirstParty: true, RedirectURIs: []string{redirectURI}, AllowedScopes: []string{"openid", "email", "offline_access"},
		}, system)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO tenant_client_enablements (tenant_id, client_id) VALUES ($1, $3), ($2, $3)`,
			ce.login.ID, ce.beta.ID, c.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	ce.tenantClient, e.clientID = e.clientID, platformID
	return ce
}

// passwordLogin signs in with the password; it returns the response that
// follows the password form.
func (b *browser) passwordLogin(t *testing.T, extra url.Values) (string, response) {
	t.Helper()
	id := b.start(t, extra)
	pw := b.toPassword(t, id, userEmail)
	return id, b.submitPassword(t, id, pw, userEmail, userPassword)
}

// tenantOf exchanges the code at the callback and returns the access
// token's tenant_id.
func (ce chooserEnv) tenantOf(t *testing.T, b *browser, callback string) string {
	t.Helper()
	cb := b.do(t, "GET", callback, nil, nil)
	loc, _ := url.Parse(cb.header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code: %s", cb.header.Get("Location"))
	}
	tr := b.exchange(t, code)
	if tr.status != http.StatusOK {
		t.Fatalf("token = %d %s", tr.status, tr.Error)
	}
	_, claims := ce.verify(t, tr.AccessToken)
	_, idClaims := ce.verify(t, tr.IDToken)
	if claims["tenant_id"] != idClaims["tenant_id"] {
		t.Fatalf("access and ID token disagree on tenant_id: %v %v", claims["tenant_id"], idClaims["tenant_id"])
	}
	s, _ := claims["tenant_id"].(string)
	return s
}

func TestTenantChooserAndSwitch(t *testing.T) {
	ce := newChooserEnv(t)
	b := ce.browser(t)

	// Two eligible Tenants: the login goes to the chooser.
	id, done := b.passwordLogin(t, nil)
	chooser := "/login/tenant?authRequest=" + url.QueryEscape(id)
	if done.status != http.StatusSeeOther || !strings.HasSuffix(done.header.Get("Location"), chooser) {
		t.Fatalf("after password = %d %s, want the chooser", done.status, done.header.Get("Location"))
	}
	page := b.do(t, "GET", chooser, nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, ">Login<") || !strings.Contains(page.body, ">Beta<") {
		t.Fatalf("chooser = %d:\n%s", page.status, page.body)
	}
	// Gamma (Client not enabled) and Delta (no Membership) are not listed.
	if strings.Contains(page.body, "Gamma") || strings.Contains(page.body, "Delta") {
		t.Fatalf("chooser lists ineligible tenants:\n%s", page.body)
	}
	csrf := csrfOf(t, page.body)
	pick := func(b *browser, tenant string) response {
		return b.do(t, "POST", "/login/tenant", url.Values{"authRequest": {id}, "csrf": {csrf}, "tenant": {tenant}}, nil)
	}

	// Tampered picks: a Tenant without Membership, one without the Client,
	// not a UUID. The chooser comes back with an error.
	for _, bad := range []string{ce.delta.ID.String(), ce.gamma.ID.String(), "beta"} {
		if r := pick(b, bad); r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, ">Beta<") {
			t.Fatalf("pick %s = %d", bad, r.status)
		}
	}
	// Another browser (no IAM Session of this login) cannot pick, even
	// with the request ID and a valid CSRF pair of its own.
	other := ce.browser(t)
	op := other.do(t, "GET", chooser, nil, nil)
	if op.status != http.StatusBadRequest {
		t.Fatalf("chooser in another browser = %d", op.status)
	}

	// Picking Beta completes the login in Beta.
	r := pick(b, ce.beta.ID.String())
	if r.status != http.StatusSeeOther {
		t.Fatalf("pick beta = %d %s", r.status, r.body)
	}
	if got := ce.tenantOf(t, b, r.header.Get("Location")); got != token.TenantClaim(ce.beta.ID) {
		t.Fatalf("tenant_id = %s, want Beta", got)
	}
	if again := pick(b, ce.login.ID.String()); again.status != http.StatusBadRequest {
		t.Fatalf("second pick for the same request = %d", again.status)
	}

	// The pick is the last-used Tenant: the next login skips the chooser.
	id2 := b.start(t, nil)
	reuse := b.do(t, "GET", "/login?authRequest="+id2, nil, nil)
	if reuse.status != http.StatusSeeOther || !strings.Contains(reuse.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("second login = %d %s, want the callback without forms", reuse.status, reuse.header.Get("Location"))
	}
	if got := ce.tenantOf(t, b, reuse.header.Get("Location")); got != token.TenantClaim(ce.beta.ID) {
		t.Fatalf("last used tenant_id = %s, want Beta", got)
	}

	// F4 switch: tenant=login&prompt=select_account reuses the IAM Session
	// (no credentials) and issues tokens for the Login Tenant.
	id3 := b.start(t, url.Values{"tenant": {"login"}, "prompt": {"select_account"}})
	sw := b.do(t, "GET", "/login?authRequest="+id3, nil, nil)
	if sw.status != http.StatusSeeOther || !strings.Contains(sw.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("switch = %d %s, want the callback without forms", sw.status, sw.header.Get("Location"))
	}
	if got := ce.tenantOf(t, b, sw.header.Get("Location")); got != token.TenantClaim(ce.login.ID) {
		t.Fatalf("switched tenant_id = %s, want Login", got)
	}
	// One IAM Session, one active Grant per Tenant: the switch added a
	// Grant for Login and left Beta's in place.
	var sessions, tenants int
	if err := ce.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(DISTINCT session_id), count(DISTINCT tenant_id) FROM grants
			WHERE account_id = $1 AND status = 'active' AND tenant_id IN ($2, $3)`, ce.acct.ID, ce.login.ID, ce.beta.ID).Scan(&sessions, &tenants)
	}); err != nil {
		t.Fatal(err)
	}
	if sessions != 1 || tenants != 2 {
		t.Fatalf("grants after switch: %d sessions, %d tenants; want 1 session with Grants in both Tenants", sessions, tenants)
	}

	// prompt=select_account without a tenant: the chooser, still without
	// credentials.
	id4 := b.start(t, url.Values{"prompt": {"select_account"}})
	sel := b.do(t, "GET", "/login?authRequest="+id4, nil, nil)
	if !strings.HasSuffix(sel.header.Get("Location"), "/login/tenant?authRequest="+url.QueryEscape(id4)) {
		t.Fatalf("select_account = %d %s, want the chooser", sel.status, sel.header.Get("Location"))
	}

	// Suspended in Beta while the chooser is open: Beta is no longer
	// listed, and posting it is refused.
	if err := ce.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE memberships SET status = 'suspended' WHERE tenant_id = $1 AND account_id = $2`, ce.beta.ID, ce.acct.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page = b.do(t, "GET", "/login/tenant?authRequest="+url.QueryEscape(id4), nil, nil)
	if page.status != http.StatusOK || strings.Contains(page.body, ">Beta<") || !strings.Contains(page.body, ">Login<") {
		t.Fatalf("chooser after suspension = %d:\n%s", page.status, page.body)
	}
	r = b.do(t, "POST", "/login/tenant", url.Values{"authRequest": {id4}, "csrf": {csrfOf(t, page.body)}, "tenant": {ce.beta.ID.String()}}, nil)
	if r.status != http.StatusUnprocessableEntity {
		t.Fatalf("pick suspended beta = %d", r.status)
	}
}

// TestOneEligibleTenantNoChooser: with one eligible Tenant the chooser is
// never shown, even with prompt=select_account.
func TestOneEligibleTenantNoChooser(t *testing.T) {
	ce := newChooserEnv(t)
	if err := ce.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE tenant_client_enablements SET enabled = false WHERE tenant_id = $1`, ce.beta.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	b := ce.browser(t)
	_, done := b.passwordLogin(t, url.Values{"prompt": {"select_account"}})
	if done.status != http.StatusSeeOther || !strings.Contains(done.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("login = %d %s, want the callback", done.status, done.header.Get("Location"))
	}
	if got := ce.tenantOf(t, b, done.header.Get("Location")); got != token.TenantClaim(ce.login.ID) {
		t.Fatalf("tenant_id = %s, want Login", got)
	}
}

// TestChooserNoTenantLeft: suspended everywhere while the chooser is open,
// the page ends the request with access_denied and audits the refusal.
func TestChooserNoTenantLeft(t *testing.T) {
	ce := newChooserEnv(t)
	ctx := context.Background()
	b := ce.browser(t)
	id, done := b.passwordLogin(t, nil)
	if !strings.Contains(done.header.Get("Location"), "/login/tenant") {
		t.Fatalf("after password = %s, want the chooser", done.header.Get("Location"))
	}
	if err := ce.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE memberships SET status = 'suspended' WHERE account_id = $1`, ce.acct.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r := b.do(t, "GET", "/login/tenant?authRequest="+url.QueryEscape(id), nil, nil)
	loc, _ := url.Parse(r.header.Get("Location"))
	if r.status != http.StatusSeeOther || loc == nil || loc.Query().Get("error") != "access_denied" || loc.Query().Get("state") != "st-1" {
		t.Fatalf("chooser with nothing left = %d %s", r.status, r.header.Get("Location"))
	}
	var n int
	if err := ce.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'login.tenant_denied' AND subject_account_id = $1
			AND details->>'via' = 'chooser'`, ce.acct.ID).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("tenant_denied audit records = %d, want 1", n)
	}
	// The request is gone.
	if again := b.do(t, "GET", "/login/tenant?authRequest="+url.QueryEscape(id), nil, nil); again.status != http.StatusBadRequest {
		t.Fatalf("chooser after the refusal = %d", again.status)
	}
}
