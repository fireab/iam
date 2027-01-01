package web_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// thirdParty makes the env's Client a Third-party Client. Call it before
// the Client is used (the registry caches it).
func (e *env) thirdParty(t *testing.T, scopes ...string) {
	t.Helper()
	e.exec(t, `UPDATE clients SET first_party = false, allowed_scopes = $2 WHERE client_id = $1`, e.clientID, scopes)
}

// enterAt starts a login and signs in (or reuses the session); it returns
// the request ID and where the browser goes next.
func (b *browser) enterAt(t *testing.T, extra url.Values) (string, string) {
	t.Helper()
	id := b.start(t, extra)
	r := b.do(t, "GET", "/login?authRequest="+id, nil, nil)
	if r.status == http.StatusOK {
		r = b.submitPassword(t, id, b.toPassword(t, id, userEmail), userEmail, userPassword)
	}
	if r.status != http.StatusSeeOther {
		t.Fatalf("login = %d\n%s", r.status, r.body)
	}
	return id, r.header.Get("Location")
}

var scopeRe = regexp.MustCompile(`name="scope" value="([^"]+)"`)

func scopesOn(page response) []string {
	var out []string
	for _, m := range scopeRe.FindAllStringSubmatch(page.body, -1) {
		out = append(out, m[1])
	}
	return out
}

// consentPage opens the Consent page at loc, which must ask for exactly
// want.
func (b *browser) consentPage(t *testing.T, loc string, want ...string) response {
	t.Helper()
	if !strings.Contains(loc, "/login/consent?authRequest=") {
		t.Fatalf("sent to %s, want the Consent page", loc)
	}
	p := b.do(t, "GET", loc, nil, nil)
	if got := scopesOn(p); p.status != http.StatusOK || !slices.Equal(got, want) {
		t.Fatalf("consent page = %d, asks for %v, want %v\n%s", p.status, got, want, p.body)
	}
	return p
}

func (b *browser) answer(t *testing.T, id string, page response, decision string) response {
	t.Helper()
	return b.do(t, "POST", "/login/consent", url.Values{
		"authRequest": {id}, "csrf": {csrfOf(t, page.body)}, "scope": scopesOn(page), "decision": {decision},
	}, nil)
}

func wantCallback(t *testing.T, what, loc string) {
	t.Helper()
	if !strings.Contains(loc, "/oauth/authorize/callback") {
		t.Fatalf("%s: sent to %s, want the callback", what, loc)
	}
}

func wantClientError(t *testing.T, what, loc, code string) {
	t.Helper()
	u, _ := url.Parse(loc)
	if !strings.HasPrefix(loc, redirectURI) || u.Query().Get("error") != code || u.Query().Get("state") != "st-1" || u.Query().Get("code") != "" {
		t.Fatalf("%s: sent to %s, want the Client with error=%s", what, loc, code)
	}
}

// codeAt follows the callback to the Client and returns the code.
func (b *browser) codeAt(t *testing.T, callback string) string {
	t.Helper()
	wantCallback(t, "code", callback)
	loc, _ := url.Parse(b.do(t, "GET", callback, nil, nil).header.Get("Location"))
	return loc.Query().Get("code")
}

func TestConsent(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.thirdParty(t, "openid", "email", "offline_access")
	b := e.browser(t)

	// The first login asks for every scope, naming the Client and Tenant.
	id, loc := b.enterAt(t, nil)
	page := b.consentPage(t, loc, "openid", "email")
	if !strings.Contains(page.body, "SPA wants to use your account in Login") || !strings.Contains(page.body, "See your email address") {
		t.Fatalf("consent page:\n%s", page.body)
	}
	am := b.do(t, "GET", loc, nil, func(r *http.Request) { r.Header.Set("Accept-Language", "am") })
	if !strings.Contains(am.body, "የኢሜይል አድራሻዎን ማየት") {
		t.Errorf("no Amharic consent page:\n%s", am.body)
	}

	// No code without it, and nobody else can answer.
	other := e.browser(t)
	if r := other.do(t, "GET", loc, nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("consent page in another browser = %d", r.status)
	}
	if r := b.do(t, "POST", "/login/consent", url.Values{"authRequest": {id}, "decision": {"allow"}}, nil); r.status != http.StatusForbidden {
		t.Errorf("answer without a CSRF token = %d", r.status)
	}
	// A page that did not show every scope gives no Consent.
	stale := b.do(t, "POST", "/login/consent", url.Values{
		"authRequest": {id}, "csrf": {csrfOf(t, page.body)}, "scope": {"openid"}, "decision": {"allow"}}, nil)
	b.consentPage(t, stale.header.Get("Location"), "openid", "email")

	r := b.answer(t, id, page, "allow")
	tr := b.exchange(t, b.codeAt(t, r.header.Get("Location")))
	if tr.status != http.StatusOK || tr.IDToken == "" {
		t.Fatalf("token = %+v", tr)
	}
	if again := b.answer(t, id, page, "allow"); again.status != http.StatusBadRequest {
		t.Errorf("second answer = %d", again.status)
	}

	// Not again for the same scopes, or fewer; prompt=none works.
	for _, extra := range []url.Values{nil, {"scope": {"openid"}}, {"prompt": {"none"}}} {
		_, loc = b.enterAt(t, extra)
		wantCallback(t, extra.Encode(), loc)
	}

	// One more scope: only that one is asked for.
	more := url.Values{"scope": {"openid email offline_access"}}
	_, loc = b.enterAt(t, url.Values{"scope": more["scope"], "prompt": {"none"}})
	wantClientError(t, "prompt=none", loc, "consent_required")
	id, loc = b.enterAt(t, more)
	page = b.consentPage(t, loc, "offline_access")

	// Declining tells the Client, and what was agreed before stays.
	wantClientError(t, "decline", b.answer(t, id, page, "decline").header.Get("Location"), "access_denied")
	if r := b.do(t, "GET", loc, nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("consent page after declining = %d", r.status)
	}
	_, loc = b.enterAt(t, nil)
	wantCallback(t, "after declining", loc)

	id, loc = b.enterAt(t, more)
	b.answer(t, id, b.consentPage(t, loc, "offline_access"), "allow")
	_, loc = b.enterAt(t, more)
	wantCallback(t, "after the extra scope", loc)

	// prompt=consent asks for all of them again.
	_, loc = b.enterAt(t, url.Values{"prompt": {"consent"}})
	b.consentPage(t, loc, "openid", "email")

	for action, want := range map[string]int{"consent.given": 2, "consent.declined": 1} {
		if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1 AND tenant_id = $2 AND subject_account_id = $3`, action, e.tenantID, e.acct.ID); n != want {
			t.Errorf("%s audited %d times, want %d", action, n, want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'consent.given'`); n != 2 {
		t.Errorf("consent.given published %d times, want 2", n)
	}
}

func TestConsentAfterReuseInAnotherTab(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.thirdParty(t, "openid", "email")
	b := e.browser(t)
	id1, loc1 := b.enterAt(t, nil)
	_, loc2 := b.enterAt(t, nil)
	b.answer(t, id1, b.consentPage(t, loc1, "openid", "email"), "allow")
	// The second tab's page has nothing left to ask.
	wantCallback(t, "second tab", b.do(t, "GET", loc2, nil, nil).header.Get("Location"))
}

func TestConsentNeverForFirstParty(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	for _, extra := range []url.Values{nil, {"prompt": {"consent"}}, {"scope": {"openid email offline_access"}}} {
		_, loc := b.enterAt(t, extra)
		wantCallback(t, extra.Encode(), loc)
	}
	if n := e.count(t, `SELECT count(*) FROM consents`); n != 0 {
		t.Errorf("%d consents stored for a First-party Client", n)
	}
}

func TestConsentPerTenant(t *testing.T) {
	ce := newChooserEnv(t)
	ce.thirdParty(t, "openid", "email")
	b := ce.browser(t)
	for _, ten := range []struct {
		slug, name string
		id         uuid.UUID
	}{{"login", "Login", ce.login.ID}, {"beta", "Beta", ce.beta.ID}} {
		in := url.Values{"tenant": {ten.slug}}
		id, loc := b.enterAt(t, in)
		page := b.consentPage(t, loc, "openid", "email")
		if !strings.Contains(page.body, "in "+ten.name) {
			t.Errorf("page does not name %s:\n%s", ten.name, page.body)
		}
		if got := ce.tenantOf(t, b, b.answer(t, id, page, "allow").header.Get("Location")); got != token.TenantClaim(ten.id) {
			t.Errorf("tenant_id = %s, want %s", got, ten.name)
		}
		_, loc = b.enterAt(t, in)
		wantCallback(t, "second login in "+ten.name, loc)
	}
}

// TestConsentTenantLost: suspended while the page is open.
func TestConsentTenantLost(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.thirdParty(t, "openid", "email")
	b := e.browser(t)
	id, loc := b.enterAt(t, nil)
	page := b.consentPage(t, loc, "openid", "email")
	e.exec(t, `UPDATE memberships SET status = 'suspended' WHERE account_id = $1`, e.acct.ID)
	back := b.answer(t, id, page, "allow").header.Get("Location")
	wantClientError(t, "suspended", b.do(t, "GET", back, nil, nil).header.Get("Location"), "access_denied")
	if n := e.count(t, `SELECT count(*) FROM consents`); n != 0 {
		t.Errorf("%d consents stored", n)
	}
}

func TestConsentDescribesPermissions(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.thirdParty(t, "openid", "inventory:read", "inventory:write")
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		c, err := clients.Lookup(ctx, tx, e.clientID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO permissions (id, client_id, tenant_id, name, description)
			VALUES ($1, $3, $4, 'inventory:read', 'See <stock> levels'), ($2, $3, $4, 'inventory:write', NULL)`, uuid.New(), uuid.New(), c.ID, e.tenantID)
		return err
	})
	b := e.browser(t)
	_, loc := b.enterAt(t, url.Values{"scope": {"openid inventory:read inventory:write"}})
	page := b.consentPage(t, loc, "openid", "inventory:read", "inventory:write")
	for _, want := range []string{"See &lt;stock&gt; levels", "Use the permission inventory:write"} {
		if !strings.Contains(page.body, want) {
			t.Errorf("page lacks %q:\n%s", want, page.body)
		}
	}
}

// TestConsentAnsweredOnce: of answers sent at once only one counts, and the
// record says the same as what the Client hears.
func TestConsentAnsweredOnce(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.thirdParty(t, "openid", "email")
	b := e.browser(t)
	for round := range 5 {
		id, loc := b.enterAt(t, url.Values{"prompt": {"consent"}})
		page := b.consentPage(t, loc, "openid", "email")
		answers := make([]response, 4)
		var wg sync.WaitGroup
		for i := range answers {
			wg.Go(func() { answers[i] = b.answer(t, id, page, []string{"allow", "decline"}[i%2]) })
		}
		wg.Wait()
		won := 0
		for _, r := range answers {
			if r.status == http.StatusSeeOther {
				won++
			}
		}
		records := e.count(t, `SELECT count(*) FROM audit_events WHERE action IN ('consent.given', 'consent.declined')`)
		if won != 1 || records != round+1 {
			t.Fatalf("round %d: %d answers accepted, %d recorded in all", round, won, records)
		}
	}
}

// TestGrantWithoutConsent: a Grant from when the Client was First-party
// gives nothing more once it is not.
func TestGrantWithoutConsent(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	tr := b.exchange(t, b.code(t, "openid email offline_access"))
	e.thirdParty(t, "openid", "email", "offline_access")
	if r := b.refresh(t, tr.RefreshToken); r.Error != "invalid_grant" {
		t.Errorf("refresh = %+v", r)
	}
	if status, _, _ := b.userinfo(t, http.MethodGet, tr.AccessToken); status != http.StatusForbidden {
		t.Errorf("userinfo = %d", status)
	}
}

func TestWithdrawConsent(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.thirdParty(t, "openid", "email", "offline_access")
	b := e.browser(t)
	in := url.Values{"scope": {"openid offline_access"}}
	id, loc := b.enterAt(t, in)
	tr := b.exchange(t, b.codeAt(t, b.answer(t, id, b.consentPage(t, loc, "openid", "offline_access"), "allow").header.Get("Location")))
	if tr.status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("token = %+v", tr)
	}
	_, loc = b.enterAt(t, in)
	pending := b.codeAt(t, loc) // issued, not exchanged yet

	var c clients.Client
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) (err error) {
		c, err = clients.Lookup(ctx, tx, e.clientID)
		return err
	})
	store := session.NewStore(e.d.Pool, e.rdb)
	key := session.ConsentKey{AccountID: e.acct.ID, ClientID: c.ID, ClientRef: c.ClientID, TenantID: e.tenantID}
	by := audit.Actor{Type: audit.ActorAccount, ID: &e.acct.ID}
	if n, err := store.WithdrawConsent(context.Background(), key, by); err != nil || n != 1 {
		t.Fatalf("withdraw = %d, %v; want 1 grant", n, err)
	}
	if _, err := store.WithdrawConsent(context.Background(), key, by); !errors.Is(err, session.ErrNoConsent) {
		t.Fatalf("second withdrawal = %v", err)
	}
	if status, body, _ := b.userinfo(t, http.MethodGet, tr.AccessToken); status != http.StatusUnauthorized || body["email"] != nil {
		t.Errorf("userinfo after withdrawal = %d %v", status, body)
	}
	if r := b.refresh(t, tr.RefreshToken); r.Error != "invalid_grant" {
		t.Errorf("refresh after withdrawal = %+v", r)
	}
	if r := b.exchange(t, pending); r.Error != "invalid_grant" {
		t.Errorf("code issued before the withdrawal = %+v", r)
	}
	for _, action := range []string{"consent.withdrawn", "grant.revoked"} {
		if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1`, action); n != 1 {
			t.Errorf("%s published %d times", action, n)
		}
	}

	// The IAM Session stays; the next login asks again and works.
	id, loc = b.enterAt(t, in)
	tr = b.exchange(t, b.codeAt(t, b.answer(t, id, b.consentPage(t, loc, "openid", "offline_access"), "allow").header.Get("Location")))
	if tr.status != http.StatusOK {
		t.Fatalf("token after consenting again = %+v", tr)
	}
	if r := b.refresh(t, tr.RefreshToken); r.status != http.StatusOK {
		t.Errorf("refresh after consenting again = %+v", r)
	}
}

// agree signs in to the Client in a Tenant, allows what it asks for and
// returns its tokens.
func (b *browser) agree(t *testing.T, tenant, scope string) tokenResponse {
	t.Helper()
	id, loc := b.enterAt(t, url.Values{"tenant": {tenant}, "scope": {scope}})
	page := b.do(t, "GET", loc, nil, nil)
	tr := b.exchange(t, b.codeAt(t, b.answer(t, id, page, "allow").header.Get("Location")))
	if tr.status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("token = %+v", tr)
	}
	return tr
}

// withdrawn checks that withdrawing the Consent in the Login Tenant was
// audited and ended its Grants, want of them, and that the one in Beta works
// on.
func (ce chooserEnv) withdrawn(t *testing.T, b *browser, want int, login, beta tokenResponse) {
	t.Helper()
	const grants = `SELECT count(*) FROM grants WHERE account_id = $1 AND tenant_id = $2 AND status = `
	if n := ce.count(t, grants+`'revoked' AND revoked_reason = 'consent_withdrawn'`, ce.acct.ID, ce.login.ID); n != want {
		t.Errorf("%d Grants revoked, want %d", n, want)
	}
	if n := ce.count(t, grants+`'active'`, ce.acct.ID, ce.login.ID); n != 0 {
		t.Errorf("%d Grants still active", n)
	}
	if r := b.refresh(t, login.RefreshToken); r.Error != "invalid_grant" {
		t.Errorf("refresh after withdrawal = %+v", r)
	}
	if r := b.refresh(t, beta.RefreshToken); r.status != http.StatusOK {
		t.Errorf("refresh in the other Tenant = %+v", r)
	}
	if n := ce.count(t, `SELECT count(*) FROM audit_events WHERE action = 'consent.withdrawn' AND tenant_id = $1 AND actor_id = $2 AND subject_account_id = $2`, ce.login.ID, ce.acct.ID); n != 1 {
		t.Errorf("consent.withdrawn audited %d times, want 1", n)
	}
}

func TestMyConsents(t *testing.T) {
	ce := newChooserEnv(t)
	ce.thirdParty(t, "openid", "offline_access", "inventory:read")
	client := ce.query(t, `SELECT id::text FROM clients WHERE client_id = $1`, ce.clientID)
	ce.exec(t, `INSERT INTO permissions (id, client_id, name, description) VALUES ($1, $2, 'inventory:read', 'See stock levels')`, uuid.New(), client)
	m, b := ce.meAPI(t), ce.browser(t)
	login, beta := b.agree(t, "login", "openid offline_access inventory:read"), b.agree(t, "beta", "openid offline_access")
	// The same Client on another device, and a Consent of someone else.
	second := ce.browser(t)
	_, loc := second.enterAt(t, url.Values{"tenant": {"login"}, "scope": {"openid"}})
	if r := second.exchange(t, second.codeAt(t, loc)); r.status != http.StatusOK {
		t.Fatalf("token on the second device = %+v", r)
	}
	stranger := ce.newAccount(t, "stranger@example.com")
	ce.exec(t, `INSERT INTO consents (account_id, client_id, tenant_id, scopes) VALUES ($1, $2, $3, '{openid}')`, stranger, client, ce.login.ID)

	type consent struct {
		Client struct {
			ID, Name string
			ClientID string `json:"client_id"`
		}
		Tenant struct{ ID, Slug, Name string }
		Scopes []struct {
			Name        string
			Description *string
		}
		GrantedAt time.Time `json:"granted_at"`
	}
	var list struct{ Data []consent }
	m.want(t, 200, "", "GET", "/consents", "", "", &list)
	if len(list.Data) != 2 || list.Data[0].Tenant.Slug != "beta" || list.Data[1].Tenant.Slug != "login" {
		t.Fatalf("%+v", list)
	}
	got := list.Data[1]
	if got.Client.ID != "cli_"+client || got.Client.ClientID != ce.clientID || got.Client.Name != "Platform SPA" ||
		got.Tenant.ID != "ten_"+ce.login.ID.String() || time.Since(got.GrantedAt) > time.Minute || len(got.Scopes) != 3 {
		t.Errorf("%+v", got)
	}
	for _, s := range got.Scopes {
		if (s.Name == "inventory:read") != (s.Description != nil && *s.Description == "See stock levels") {
			t.Errorf("scope %s: description %v", s.Name, s.Description)
		}
	}

	path := "/consents/" + got.Tenant.ID + "/" + got.Client.ID
	for _, wrong := range []string{"/consents/ten_" + ce.gamma.ID.String() + "/" + got.Client.ID, "/consents/" + got.Tenant.ID + "/cli_" + uuid.NewString(), "/consents/x/y"} {
		m.want(t, 404, "not_found", "DELETE", wrong, "", "", nil)
	}
	m.want(t, 204, "", "DELETE", path, "", "", nil)
	m.want(t, 404, "not_found", "DELETE", path, "", "", nil)
	m.want(t, 200, "", "GET", "/consents", "", "", &list)
	if len(list.Data) != 1 || list.Data[0].Tenant.Slug != "beta" {
		t.Errorf("after withdrawing: %+v", list)
	}
	ce.withdrawn(t, b, 2, login, beta)
	if n := ce.count(t, `SELECT count(*) FROM consents WHERE account_id = $1`, stranger); n != 1 {
		t.Error("another Account's Consent is gone")
	}

	// A First-party Client asks for none, so there is none to withdraw.
	ce.exec(t, `UPDATE clients SET first_party = true WHERE client_id = $1`, ce.clientID)
	m.want(t, 200, "", "GET", "/consents", "", "", &list)
	if len(list.Data) != 0 {
		t.Errorf("of a First-party Client: %+v", list)
	}
	m.want(t, 404, "not_found", "DELETE", "/consents/ten_"+ce.beta.ID.String()+"/"+got.Client.ID, "", "", nil)
}

func TestPortalConsents(t *testing.T) {
	ce := newChooserEnv(t)
	ce.thirdParty(t, "openid", "email", "offline_access")
	b, portal := ce.browser(t), ce.browser(t)
	portal.goes(t, portal.openPortal(t, "consents", userPassword), "/account/consents", "You have not given any outside application access")
	login, beta := b.agree(t, "login", "openid email offline_access"), b.agree(t, "beta", "openid offline_access")

	page := portal.do(t, "GET", "/account/consents", nil, nil)
	today := locale.Date("en", time.Now()) + ", "
	for _, want := range []string{"Platform SPA", "Login · last allowed " + today, "Beta · last allowed " + today, "See your email address"} {
		if !strings.Contains(page.body, want) {
			t.Errorf("the page misses %q:\n%s", want, page.body)
		}
	}
	client := match(t, regexp.MustCompile(`name="client" value="([^"]+)"`), page.body)
	form := func() url.Values { return url.Values{"tenant": {ce.login.ID.String()}, "client": {client}} }
	if r := portal.do(t, "POST", "/account/consents/withdraw", form(), nil); r.status != http.StatusForbidden {
		t.Errorf("without a CSRF token = %d", r.status)
	}
	ce.age(t) // needs no recent sign-in
	portal.goes(t, portal.form(t, "/account/consents/withdraw", form()), "/account/consents?done=consent", "The access is withdrawn")
	portal.form(t, "/account/consents/withdraw", form()).refused(t, "not possible any more")
	if page = portal.do(t, "GET", "/account/consents", nil, nil); strings.Contains(page.body, "Login · ") || !strings.Contains(page.body, "Beta · ") {
		t.Errorf("after withdrawing:\n%s", page.body)
	}
	ce.withdrawn(t, b, 1, login, beta)
}
