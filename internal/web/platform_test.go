package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/mfa/passkeytest"
	"github.com/fireab/iam/internal/notice"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

const (
	adminEmail = "root@example.com"
	visit      = "TICKET-1 routine check"
)

// console is a browser signed in to the Platform console.
type console struct {
	*browser
	id  uuid.UUID // the Platform Admin
	key *passkeytest.Authenticator
}

// setup runs the bootstrap command's part and registers the passkey.
func (e *env) setup(t *testing.T) *passkeytest.Authenticator {
	t.Helper()
	link, err := e.admins.Bootstrap(t.Context(), adminEmail)
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser(t)
	path := "/platform/setup/" + link
	page := b.do(t, "GET", path, nil, nil)
	if page.status != 200 || !strings.Contains(page.body, adminEmail) {
		t.Fatalf("setup page = %d\n%s", page.status, page.body)
	}
	key := passkeytest.New(e.srv.URL, rpID)
	csrf := csrfOf(t, page.body)
	ceremony, o := b.passkeyOptions(t, path+"/passkey/options", "", csrf)
	b.goes(t, b.do(t, "POST", path+"/passkey", url.Values{"csrf": {csrf}, "ceremony": {ceremony}, "credential": {string(key.Create(t, o))}}, nil),
		"/platform/sign-in?done=setup", "The passkey is registered")
	if r := b.do(t, "GET", path, nil, nil); r.status != http.StatusGone {
		t.Errorf("the used link = %d", r.status)
	}
	return key
}

// openConsole signs in with the passkey.
func (b *browser) openConsole(t *testing.T, key *passkeytest.Authenticator, reason, next string) response {
	t.Helper()
	csrf := csrfOf(t, b.do(t, "GET", "/platform/sign-in", nil, nil).body)
	ceremony, o := b.passkeyOptions(t, "/platform/sign-in/passkey/options", "", csrf)
	return b.do(t, "POST", "/platform/sign-in/passkey", url.Values{
		"csrf": {csrf}, "next": {next}, "reason": {reason}, "ceremony": {ceremony}, "credential": {string(key.Get(t, o))},
	}, nil)
}

func (e *env) console(t *testing.T) console {
	t.Helper()
	c := console{browser: e.browser(t), key: e.setup(t)}
	c.goes(t, c.openConsole(t, c.key, visit, ""), "/platform/tenants", visit)
	c.id = e.accountOf(t, adminEmail)
	return c
}

// change posts a form of the console with its token.
func (c console) change(t *testing.T, path string, form url.Values) response {
	t.Helper()
	form.Set("csrf", csrfOf(t, c.do(t, "GET", "/platform/accounts", nil, nil).body))
	return c.do(t, "POST", "/platform"+path, form, nil)
}

// because is a form with a reason.
func because(pairs ...string) url.Values {
	f := url.Values{"reason": {"TICKET-2 asked by the customer"}}
	for i := 0; i < len(pairs); i += 2 {
		f.Add(pairs[i], pairs[i+1])
	}
	return f
}

// events counts the audit events of an action with an actor, reason and IP.
func (c console) events(t *testing.T, action, reason string) int {
	t.Helper()
	return c.e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1 AND reason = $2 AND actor_type = 'platform_admin' AND actor_id = $3 AND ip IS NOT NULL`, action, reason, c.id)
}

// notices sends what waits and returns to whom, with the subject.
func (e *env) notices(t *testing.T) []string {
	t.Helper()
	e.out.mu.Lock()
	n := len(e.out.email)
	e.out.mu.Unlock()
	d := events.NewDispatcher(e.d.Pool)
	d.Handle(session.EventSecurityNotice, notice.New(e.contact).Handle)
	for {
		done, err := d.DispatchOnce(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if done == 0 {
			break
		}
	}
	e.out.mu.Lock()
	defer e.out.mu.Unlock()
	var out []string
	for _, m := range e.out.email[n:] {
		out = append(out, m.To+": "+m.Subject)
	}
	return out
}

var consolePaths = []string{"/platform/tenants", "/platform/accounts", "/platform/clients", "/platform/admins", "/platform/keys", "/platform/audit", "/platform/passkeys"}

// TestConsoleSignIn: only a passkey and a reason open the console, only for a
// Platform Admin, for 15 minutes without use and one hour.
func TestConsoleSignIn(t *testing.T) {
	e := newEnv(t, fastArgon2)
	key := e.setup(t)
	b := e.browser(t)
	signedOut := func(when string) {
		t.Helper()
		for _, path := range consolePaths {
			if r := b.do(t, "GET", path, nil, nil); r.status != 303 || !strings.HasPrefix(r.header.Get("Location"), e.srv.URL+"/platform/sign-in?next=") {
				t.Fatalf("%s %s = %d %s", path, when, r.status, r.header.Get("Location"))
			}
		}
	}
	signedOut("signed out")
	b.openPortal(t, "", userPassword)
	signedOut("with an ordinary IAM Session")

	b.openConsole(t, key, " ", "").refused(t, "Enter a reason")
	b.openConsole(t, key, strings.Repeat("x", 501), "").refused(t, "Enter a reason")
	stranger := passkeytest.New(e.srv.URL, rpID)
	other := e.newAccount(t, "other@example.com")
	e.givePasskey(t, other, stranger)
	b.openConsole(t, stranger, visit, "").refused(t, "cannot open the Platform console")
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'login.failed' AND details->>'reason' = 'not_platform_admin' AND subject_account_id = $1`, other); n != 1 {
		t.Errorf("%d refusals audited", n)
	}
	signedOut("refused")

	r := b.openConsole(t, key, visit, "//evil.example/platform/tenants")
	b.goes(t, r, "/platform/tenants", visit)
	cookie := r.header.Get("Set-Cookie")
	for _, want := range []string{"__Host-iam_platform=", "HttpOnly", "Secure", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("cookie %q lacks %s", cookie, want)
		}
	}
	admin := e.accountOf(t, adminEmail)
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'platform.signed_in' AND reason = $1 AND subject_account_id = $2`, visit, admin); n != 1 {
		t.Errorf("%d sign-ins audited", n)
	}
	// The console's session signs in nowhere else.
	jar, _ := url.Parse(e.srv.URL)
	for _, c := range b.c.Jar.Cookies(jar) {
		if c.Name == session.PlatformCookieName {
			if r := e.browser(t).do(t, "GET", "/account", nil, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: session.CookieName, Value: c.Value}) }); r.status != 303 {
				t.Errorf("the account portal with the console's cookie = %d", r.status)
			}
		}
	}

	timeouts := e.query(t, `SELECT (idle_expires_at - last_seen_at)::text || ' ' || (expires_at - auth_time)::text FROM iam_sessions WHERE platform_reason IS NOT NULL`)
	if timeouts != "00:15:00 01:00:00" {
		t.Errorf("timeouts = %s", timeouts)
	}
	for _, end := range []string{"idle_expires_at", "expires_at"} {
		e.exec(t, `UPDATE iam_sessions SET `+end+` = now() - interval '1 second' WHERE platform_reason IS NOT NULL`)
		signedOut("after " + end)
		b.goes(t, b.openConsole(t, key, visit, "/platform/keys"), "/platform/keys", "Rotate now")
	}

	c := console{browser: b, id: admin, key: key}
	b.goes(t, c.change(t, "/sign-out", url.Values{}), "/platform/sign-in?done=signed_out", "You are signed out")
	signedOut("after signing out")
}

// givePasskey registers a passkey for the Account without its pages.
func (e *env) givePasskey(t *testing.T, id uuid.UUID, key *passkeytest.Authenticator) {
	t.Helper()
	ctx := t.Context()
	o, err := e.passkeys.BeginEnroll(ctx, id, "x", "test")
	if err != nil {
		t.Fatal(err)
	}
	answer := mfa.Answer{Request: "test", ID: o.ID, JSON: key.Create(t, o.PublicKey)}
	if _, err := e.passkeys.EnrollFirst(ctx, id, answer, "Key", audit.Actor{Type: audit.ActorSystem},
		func(context.Context, pgx.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// TestConsoleNeedsAReason: no form that changes something works without a
// reason, or without the token of the console's pages.
func TestConsoleNeedsAReason(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	ten, acc, cli := "ten_"+e.tenantID.String(), "acc_"+e.acct.ID.String(), "cli_"+e.query(t, `SELECT id::text FROM clients WHERE client_id = $1`, e.clientID)
	raw, err := os.ReadFile("platform.go")
	if err != nil {
		t.Fatal(err)
	}
	forms := regexp.MustCompile(`\tchange\("([^"]+)"`).FindAllStringSubmatch(string(raw), -1)
	if len(forms) != 18 {
		t.Fatalf("%d forms", len(forms))
	}
	state := func() string {
		return e.query(t, `SELECT concat((SELECT count(*) FROM audit_events WHERE action NOT LIKE 'platform.%.viewed'), ' ', (SELECT count(*) FROM outbox_events))`)
	}
	csrf := csrfOf(t, c.do(t, "GET", "/platform/accounts", nil, nil).body)
	before := state()
	for _, f := range forms {
		id := map[string]string{"tenants": ten, "accounts": acc, "admins": "acc_" + c.id.String(), "clients": cli, "passkeys": uuid.NewString()}[strings.Split(f[1], "/")[1]]
		path := "/platform" + strings.Replace(f[1], "{id}", id, 1)
		form := url.Values{"csrf": {csrf}, "name": {"New"}, "slug": {"login"}, "account": {acc}, "version": {"1"}, "first_party": {"no"}}
		for _, reason := range []string{"", "  ", "two\nlines", strings.Repeat("x", 501)} {
			form.Set("reason", reason)
			if r := c.do(t, "POST", path, form, nil); r.status != 422 || !strings.Contains(r.body, "Enter a reason") {
				t.Errorf("%s with reason %.10q = %d", path, reason, r.status)
			}
		}
		form.Set("reason", "why")
		form.Set("csrf", "x")
		if r := c.do(t, "POST", path, form, nil); r.status != http.StatusForbidden {
			t.Errorf("%s without the token = %d", path, r.status)
		}
		form.Set("csrf", csrf)
	}
	if after := state(); after != before {
		t.Errorf("events and messages went from %s to %s", before, after)
	}
}

// TestConsolePages: every page in both languages, with the strict CSP, no
// missing text, and the read audited with the reason of the visit.
func TestConsolePages(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	paths := append(slices.Clone(consolePaths), "/platform/confirm", "/platform/tenants/ten_"+e.tenantID.String(), "/platform/accounts/acc_"+e.acct.ID.String(),
		"/platform/accounts/acc_"+c.id.String(), "/platform/clients/cli_"+e.query(t, `SELECT id::text FROM clients WHERE client_id = $1`, e.clientID))
	for lang, word := range map[string]string{"en": "Platform console", "am": "መቆጣጠሪያ"} {
		for _, path := range paths {
			page := c.do(t, "GET", path, nil, func(r *http.Request) { r.Header.Set("Accept-Language", lang) })
			if page.status != 200 || !strings.Contains(page.body, `<html lang="`+lang+`">`) || (path != "/platform/confirm" && !strings.Contains(page.body, word)) {
				t.Errorf("%s in %s = %d\n%s", path, lang, page.status, page.body)
			}
			if inlineScriptRe.MatchString(page.body) || strings.Contains(page.body, " style=") || strings.Contains(page.body, "ZgotmplZ") {
				t.Errorf("%s has inline script or style", path)
			}
			if m := regexp.MustCompile(`[>"]\s*(platform|account|login)\.[a-z_.]+`).FindString(page.body); m != "" && path != "/platform/audit" { // it shows actions
				t.Errorf("%s in %s misses a text: %s", path, lang, m)
			}
		}
	}
	for action, want := range map[string]int{"tenants": 5, "accounts": 4, "clients": 4, "admins": 2, "keys": 2, "audit": 2} {
		if n := c.events(t, "platform."+action+".viewed", visit); n != want {
			t.Errorf("platform.%s.viewed: %d, want %d", action, n, want)
		}
	}
	for _, path := range []string{"/platform/tenants/x", "/platform/tenants/ten_" + uuid.NewString(), "/platform/accounts/acc_" + uuid.NewString(), "/platform/clients/cli_" + uuid.NewString()} {
		if r := c.do(t, "GET", path, nil, nil); r.status != 404 {
			t.Errorf("%s = %d", path, r.status)
		}
	}
	if r := c.do(t, "GET", "/platform/audit?tenant=x", nil, nil); r.status != 422 {
		t.Errorf("a bad filter = %d", r.status)
	}
	if r := c.do(t, "GET", "/platform/audit?action=platform.keys.viewed&from=2020-01-01&actor=acc_"+c.id.String(), nil, nil); r.status != 200 || !strings.Contains(r.body, visit) || strings.Contains(r.body, "platform.admins.viewed") {
		t.Errorf("filtered = %d\n%s", r.status, r.body)
	}
}

// TestConsoleTexts: every text the console names exists in both languages.
func TestConsoleTexts(t *testing.T) {
	texts := map[string]map[string]string{}
	for _, locale := range []string{"en", "am"} {
		raw, err := os.ReadFile(filepath.Join("locales", "active."+locale+".json"))
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		texts[locale] = m
	}
	files, _ := filepath.Glob("templates/platform*.html")
	idIn := regexp.MustCompile(`"(platform\.[a-z_.]+[a-z])"`)
	for _, f := range append(files, "platform.go", "platform_pages.go") {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range idIn.FindAllStringSubmatch(string(raw), -1) {
			if texts["en"][m[1]] == "" || texts["am"][m[1]] == "" {
				t.Errorf("%s: %s has no text", f, m[1])
			}
		}
	}
	for id := range texts["en"] {
		if strings.HasPrefix(id, "platform.") && texts["am"][id] == "" {
			t.Errorf("%s has no Amharic text", id)
		}
	}
}

// TestConsoleTenant takes a Tenant through its life: created, given its first
// Tenant Admin, suspended (nobody signs in), restored, deleted.
func TestConsoleTenant(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	acc := "acc_" + e.acct.ID.String()

	c.change(t, "/tenants", because("name", "Selam", "slug", "Not A Slug")).refused(t, "Enter a name, and a slug")
	c.change(t, "/tenants", because("name", "Selam", "slug", "login")).refused(t, "Another Tenant has this slug")
	r := c.change(t, "/tenants", because("name", "Selam", "slug", "selam"))
	id := uuid.MustParse(e.query(t, `SELECT id::text FROM tenants WHERE slug = 'selam'`))
	path := "/tenants/ten_" + id.String()
	c.goes(t, r, "/platform"+path+"?done=tenant_created", "Add its first Tenant Admin")
	e.notices(t)

	c.change(t, path+"/members", because("account", "acc_"+uuid.NewString())).refused(t, "ID of an active Account")
	c.change(t, path+"/members", because("account", acc, "role", uuid.NewString())).refused(t, "Roles cannot be given")
	c.change(t, path+"/members", because("account", acc, "attributes", "[")).refused(t, "must be a JSON object")
	c.goes(t, c.change(t, path+"/members", because("account", acc, "tenant_admin", "1")), "/platform"+path+"?done=member_added", "The Member is added")
	c.change(t, path+"/members", because("account", acc)).refused(t, "already a Member")
	if got := e.query(t, `SELECT added_via || ' ' || tenant_admin || ' ' || status || ' ' || (added_by = $2) FROM memberships WHERE tenant_id = $1`, id, c.id); got != "platform_admin true active true" {
		t.Errorf("Membership = %s", got)
	}
	if got := e.notices(t); len(got) != 1 || !strings.HasPrefix(got[0], userEmail) {
		t.Errorf("notices = %q", got)
	}
	// A second Member: the Tenant Admin hears of it, and so does the Account.
	second := e.newAccount(t, "second@example.com")
	c.goes(t, c.change(t, path+"/members", because("account", "acc_"+second.String())), "/platform"+path+"?done=member_added", "")
	if got := e.notices(t); len(got) != 2 {
		t.Errorf("notices = %q", got)
	}
	if n := c.events(t, "platform.membership.assigned", "TICKET-2 asked by the customer"); n != 2 {
		t.Errorf("%d assignments audited", n)
	}

	version := e.query(t, `SELECT version::text FROM tenants WHERE id = $1`, id)
	c.goes(t, c.change(t, path, because("name", "Selam Bank", "slug", "selam", "version", version)), "/platform"+path+"?done=tenant_updated", "Selam Bank")
	c.change(t, path, because("name", "Other", "slug", "selam", "version", version)).refused(t, "Somebody changed it")

	// The login Tenant, whose Client people use: suspended, nobody gets in.
	login := "/tenants/ten_" + e.tenantID.String()
	b := e.browser(t)
	if loc := b.signIn(t, userPassword); !strings.Contains(loc, "code=") {
		t.Fatalf("before = %s", loc)
	}
	c.goes(t, c.change(t, login+"/suspend", because()), "/platform"+login+"?done=tenant_suspended", "Data is deleted after")
	c.change(t, login+"/suspend", because()).refused(t, "not in the right state")
	if n := e.count(t, `SELECT count(*) FROM grants WHERE tenant_id = $1 AND revoked_at IS NULL`, e.tenantID); n != 0 {
		t.Errorf("%d Grants left", n)
	}
	if loc := e.browser(t).signIn(t, userPassword); strings.Contains(loc, "code=") {
		t.Error("a login to a suspended Tenant works")
	}
	c.goes(t, c.change(t, login+"/restore", because()), "/platform"+login+"?done=tenant_restored", "The Tenant is restored")
	if loc := e.browser(t).signIn(t, userPassword); !strings.Contains(loc, "code=") {
		t.Errorf("after the restore = %s", loc)
	}

	c.change(t, path+"/delete", because("slug", "selam")).refused(t, "not in the right state")
	c.goes(t, c.change(t, path+"/suspend", because()), "/platform"+path+"?done=tenant_suspended", "")
	e.notices(t)
	c.change(t, path+"/delete", because("slug", "login")).refused(t, "not the slug of this Tenant")
	c.goes(t, c.change(t, path+"/delete", because("slug", "selam")), "/platform"+path+"?done=tenant_deleted", "Deleted")
	if n := e.count(t, `SELECT count(*) FROM memberships WHERE tenant_id = $1`, id); n != 0 {
		t.Errorf("%d Memberships left", n)
	}
	if got := e.notices(t); len(got) != 1 || !strings.HasPrefix(got[0], userEmail) {
		t.Errorf("notices of the deletion = %q", got)
	}
}

// signIn signs in to the sample Client and returns where the browser is sent.
func (b *browser) signIn(t *testing.T, password string) string {
	t.Helper()
	id := b.start(t, nil)
	r := b.submitPassword(t, id, b.toPassword(t, id, userEmail), userEmail, password)
	for range 5 {
		loc := r.header.Get("Location")
		if loc == "" || strings.HasPrefix(loc, redirectURI) {
			return loc
		}
		r = b.do(t, "GET", loc, nil, nil)
	}
	return ""
}

// TestConsoleAccount: what a Platform Admin does to an Account, and that it is
// told each time.
func TestConsoleAccount(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	path := "/accounts/acc_" + e.acct.ID.String()
	c.goes(t, c.change(t, "/accounts", url.Values{"identifier": {" " + strings.ToUpper(userEmail)}}), "/platform"+path, userEmail)
	c.change(t, "/accounts", url.Values{"identifier": {"nobody@example.com"}}).refused(t, "No Account has exactly")
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'platform.accounts.searched' AND details::text NOT LIKE '%example.com%'`); n != 2 {
		t.Errorf("%d searches audited", n)
	}
	key := passkeytest.New(e.srv.URL, rpID)
	e.givePasskey(t, e.acct.ID, key)
	e.notices(t)
	told := func() {
		t.Helper()
		if got := e.notices(t); len(got) != 1 || !strings.HasPrefix(got[0], userEmail) {
			t.Errorf("notices = %q", got)
		}
	}
	sessions := func() int {
		return e.count(t, `SELECT count(*) FROM iam_sessions WHERE account_id = $1 AND revoked_at IS NULL`, e.acct.ID)
	}

	e.browser(t).openPortal(t, "", userPassword)
	c.goes(t, c.change(t, path+"/end-sessions", because()), "/platform"+path+"?done=sessions_ended", "The sessions are ended")
	if n := sessions(); n != 0 {
		t.Errorf("%d sessions left", n)
	}
	told()
	e.browser(t).openPortal(t, "", userPassword)
	c.goes(t, c.change(t, path+"/reset-mfa", because()), "/platform"+path+"?done=mfa_reset", "The second factors are removed")
	if n := e.count(t, `SELECT count(*) FROM webauthn_credentials WHERE account_id = $1`, e.acct.ID); n != 0 || sessions() != 0 {
		t.Errorf("%d passkeys and %d sessions left", n, sessions())
	}
	told()
	c.goes(t, c.change(t, path+"/disable", because()), "/platform"+path+"?done=account_disabled", "The Account is disabled")
	e.browser(t).openPortal(t, "", userPassword).refused(t, "incorrect")
	told()
	c.change(t, path+"/disable", because()).refused(t, "Somebody changed it")
	c.goes(t, c.change(t, path+"/enable", because()), "/platform"+path+"?done=account_enabled", "The Account is enabled")
	e.browser(t).goes(t, e.browser(t).openPortal(t, "", userPassword), "/account", "")
	told()

	own := "/accounts/acc_" + c.id.String()
	c.change(t, own+"/disable", because()).refused(t, "is a Platform Admin")
	c.change(t, own+"/reset-mfa", because()).refused(t, "is a Platform Admin")
}

// TestConsoleClients registers a Platform Client and changes it.
func TestConsoleClients(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	c.change(t, "/clients", because("name", "Ledger", "type", "service", "auth_method", "private_key_jwt")).refused(t, "not valid")
	c.change(t, "/clients", because("name", "Ledger", "type", "confidential", "auth_method", "private_key_jwt", "keys", "{}")).refused(t, "must be a JWK Set")
	form := because("name", "Ledger", "type", "confidential", "auth_method", "client_secret_basic", "redirect_uris", "https://a.example/cb\nhttps://b.example/cb", "scopes", "openid email")
	r := c.change(t, "/clients", form)
	id := e.query(t, `SELECT id::text FROM clients WHERE name = 'Ledger' AND owner_tenant_id IS NULL AND NOT first_party`)
	if r.status != 200 || !strings.Contains(r.body, "client_secret") || !strings.Contains(r.body, "not shown again") {
		t.Fatalf("created = %d\n%s", r.status, r.body)
	}
	path := "/clients/cli_" + id
	version := func() string { return e.query(t, `SELECT version::text FROM clients WHERE id = $1`, id) }
	first := version()
	c.goes(t, c.change(t, path+"/first-party", because("version", first, "first_party", "yes")), "/platform"+path+"?done=client_updated", "Make it Third-party")
	c.change(t, path+"/first-party", because("version", first, "first_party", "no")).refused(t, "Somebody changed it")
	form = because("version", version(), "name", "Ledger 2", "redirect_uris", "https://a.example/cb", "scopes", "openid", "enabled", "1")
	c.goes(t, c.change(t, path, form), "/platform"+path+"?done=client_updated", "Ledger 2")
	form.Set("version", version())
	form.Set("redirect_uris", "javascript:alert(1)")
	c.change(t, path, form).refused(t, "redirect_uris")

	// One of a Tenant: only First-party is the Platform's to decide.
	own := e.query(t, `SELECT id::text FROM clients WHERE client_id = $1`, e.clientID)
	c.goes(t, c.change(t, "/clients/find", url.Values{"client_id": {e.clientID}}), "/platform/clients/cli_"+own, "belongs to a Tenant")
	c.change(t, "/clients/find", url.Values{"client_id": {"nope"}}).refused(t, "No Client has this")
	if r := c.change(t, "/clients/cli_"+own, because("version", "1", "name", "Mine")); r.status != 404 {
		t.Errorf("another's Client changed = %d", r.status)
	}
	c.goes(t, c.change(t, "/clients/cli_"+own+"/first-party", because("version", e.query(t, `SELECT version::text FROM clients WHERE id = $1`, own), "first_party", "no")),
		"/platform/clients/cli_"+own+"?done=client_updated", "Make it First-party")
}

// TestConsoleAdmins: the role is given and taken by another Platform Admin
// only, after a recent sign-in, and never by the last one from themself.
func TestConsoleAdmins(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	second := "acc_" + e.acct.ID.String()
	c.change(t, "/admins", because("account", second)).refused(t, "have a passkey")
	// One that never asked for a PIN cannot sign in to the console.
	weak := passkeytest.New(e.srv.URL, rpID)
	weak.NoUV = true
	e.givePasskey(t, e.acct.ID, weak)
	c.change(t, "/admins", because("account", second)).refused(t, "have a passkey")
	key := passkeytest.New(e.srv.URL, rpID)
	e.givePasskey(t, e.acct.ID, key)
	c.change(t, "/admins/acc_"+c.id.String()+"/remove", because()).refused(t, "Nobody else could open")

	// After 10 minutes the passkey is asked for again.
	e.exec(t, `UPDATE iam_sessions SET auth_time = now() - interval '11 minutes' WHERE platform_reason IS NOT NULL`)
	if r := c.do(t, "GET", "/platform/admins", nil, nil); strings.Contains(r.body, `action="/platform/admins"`) || !strings.Contains(r.body, "Confirm with your passkey first") {
		t.Errorf("the form is offered\n%s", r.body)
	}
	c.goes(t, c.change(t, "/admins", because("account", second)), "/platform/confirm?next=%2Fplatform%2Fadmins", "Use your passkey again")
	csrf := csrfOf(t, c.do(t, "GET", "/platform/confirm?next=/platform/admins", nil, nil).body)
	confirm := func(k *passkeytest.Authenticator) response {
		t.Helper()
		ceremony, o := c.passkeyOptions(t, "/platform/confirm/passkey/options", "", csrf)
		return c.do(t, "POST", "/platform/confirm/passkey", url.Values{"csrf": {csrf}, "next": {"/platform/admins"}, "ceremony": {ceremony}, "credential": {string(k.Get(t, o))}}, nil)
	}
	if r := confirm(key); r.status != 422 {
		t.Errorf("another Account's passkey = %d", r.status)
	}
	ends := e.query(t, `SELECT max(expires_at)::text FROM iam_sessions WHERE platform_reason IS NOT NULL`)
	c.goes(t, confirm(c.key), "/platform/admins?done=confirmed", "Confirmed.")
	if got := e.query(t, `SELECT max(expires_at)::text FROM iam_sessions WHERE platform_reason IS NOT NULL`); got != ends {
		t.Errorf("confirming moved the end from %s to %s", ends, got)
	}

	e.notices(t)
	c.goes(t, c.change(t, "/admins", because("account", second)), "/platform/admins?done=admin_granted", userEmail)
	c.change(t, "/admins", because("account", second)).refused(t, "Platform Admin already")
	if got := e.notices(t); len(got) != 1 || !strings.HasPrefix(got[0], userEmail) {
		t.Errorf("notices = %q", got)
	}
	other := console{browser: e.browser(t), id: e.acct.ID, key: key}
	other.goes(t, other.openConsole(t, key, visit, ""), "/platform/tenants", visit)
	c.goes(t, c.change(t, "/admins/"+second+"/remove", because()), "/platform/admins?done=admin_revoked", "role is removed")
	if r := other.do(t, "GET", "/platform/tenants", nil, nil); r.status != 303 {
		t.Errorf("a former Platform Admin's page = %d", r.status)
	}
	other.openConsole(t, key, visit, "").refused(t, "cannot open")

	if _, err := e.admins.Bootstrap(t.Context(), userEmail); err == nil {
		t.Error("bootstrap works while a Platform Admin can sign in")
	}
}

// TestConsoleKeys rotates the signing key: it is refused while the next key is
// new, and tokens of the old key stay good.
func TestConsoleKeys(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	c.change(t, "/keys/rotate", because()).refused(t, "Try again in 10 minutes")
	e.exec(t, `UPDATE signing_keys SET created_at = now() - interval '11 minutes' WHERE status = 'next'`)
	old := e.signer.KeyID()
	c.goes(t, c.change(t, "/keys/rotate", because()), "/platform/keys?done=keys_rotated", "Retired: still verifies")
	if err := e.rotating.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.signer.KeyID() == old || c.events(t, "signing_key.rotated", "TICKET-2 asked by the customer") != 1 {
		t.Error("the key did not change, or it is not audited")
	}
	kids := map[string]bool{}
	for _, k := range e.signer.JWKS().Keys {
		kids[k.KeyID] = true
	}
	if !kids[old] || !kids[e.signer.KeyID()] || len(kids) != 3 {
		t.Errorf("JWKS = %v, want the old, the current and the next key", kids)
	}
}

// TestLastPlatformAdminStays: the only Platform Admin cannot delete their own
// Account, on the portal or with the API, until there is another one.
func TestLastPlatformAdminStays(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.console(t)
	admin := e.accountOf(t, adminEmail)
	leave := func() error {
		_, err := e.accounts.Delete(t.Context(), account.Caller{
			AccountID: admin, AuthTime: time.Now(), ACR: token.ACRPhishingResistant, Actor: audit.Actor{Type: audit.ActorAccount, ID: &admin},
		})
		return err
	}
	if err := leave(); !errors.Is(err, platformadmin.ErrLastAdmin) {
		t.Fatalf("the last one = %v", err)
	}
	e.givePasskey(t, e.acct.ID, passkeytest.New(e.srv.URL, rpID))
	e.exec(t, `INSERT INTO platform_admins (account_id) VALUES ($1)`, e.acct.ID)
	if err := leave(); err != nil {
		t.Errorf("one of two = %v", err)
	}
}

// TestConsolePasskeys: a Platform Admin manages passkeys in the console, after
// a recent sign-in there, and nowhere else: a stolen password must not lead to
// a passkey that opens the console.
func TestConsolePasskeys(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.console(t)
	if e.query(t, `SELECT (last_login_at IS NOT NULL)::text FROM accounts WHERE id = $1`, c.id) != "true" {
		t.Error("the sign-in does not count as a login")
	}
	first := e.query(t, `SELECT id::text FROM webauthn_credentials WHERE account_id = $1`, c.id)
	c.change(t, "/passkeys/"+first+"/remove", because()).refused(t, "You need this passkey")

	add := func(key *passkeytest.Authenticator) response {
		t.Helper()
		csrf := csrfOf(t, c.do(t, "GET", "/platform/passkeys", nil, nil).body)
		ceremony, o := c.passkeyOptions(t, "/platform/passkeys/passkey/options", "", csrf)
		return c.change(t, "/passkeys", because("ceremony", ceremony, "credential", string(key.Create(t, o))))
	}
	weak, spare := passkeytest.New(e.srv.URL, rpID), passkeytest.New(e.srv.URL, rpID)
	weak.NoUV = true
	add(weak).refused(t, "")
	c.goes(t, add(spare), "/platform/passkeys?done=passkey_added", "The passkey is added")
	if n := c.events(t, "mfa.enrolled", "TICKET-2 asked by the customer"); n != 2 {
		t.Errorf("%d additions audited, want the refused one and the other", n)
	}
	c.goes(t, c.change(t, "/passkeys/"+first+"/remove", because()), "/platform/passkeys?done=passkey_removed", "The passkey is removed")
	b := e.browser(t)
	b.goes(t, b.openConsole(t, spare, visit, ""), "/platform/tenants", visit)

	e.exec(t, `UPDATE iam_sessions SET auth_time = now() - interval '11 minutes' WHERE platform_reason IS NOT NULL`)
	if r := c.do(t, "GET", "/platform/passkeys", nil, nil); strings.Contains(r.body, "data-options") || !strings.Contains(r.body, "Confirm with your passkey first") {
		t.Errorf("the form is offered\n%s", r.body)
	}
	c.goes(t, c.change(t, "/passkeys", because()), "/platform/confirm?next=%2Fplatform%2Fpasskeys", "")

	// The account portal, for the everyday Account made a Platform Admin.
	e.givePasskey(t, e.acct.ID, passkeytest.New(e.srv.URL, rpID))
	mine := account.Caller{AccountID: e.acct.ID, AuthTime: time.Now(), ACR: token.ACRPhishingResistant, Actor: audit.Actor{Type: audit.ActorAccount, ID: &e.acct.ID}}
	if _, err := e.accounts.BeginPasskey(t.Context(), mine); err != nil {
		t.Fatalf("an ordinary Account = %v", err)
	}
	e.exec(t, `INSERT INTO platform_admins (account_id) VALUES ($1)`, e.acct.ID)
	_, begin := e.accounts.BeginPasskey(t.Context(), mine)
	_, done := e.accounts.AddPasskey(t.Context(), mine, "x", nil, "")
	for what, err := range map[string]error{"begin": begin, "add": done, "remove": e.accounts.RemovePasskey(t.Context(), mine, uuid.New())} {
		if !errors.Is(err, platformadmin.ErrIsAdmin) {
			t.Errorf("%s in the portal = %v", what, err)
		}
	}
	p := e.browser(t)
	p.openPortal(t, "", userPassword)
	if r := p.do(t, "GET", "/account/security", nil, nil); !strings.Contains(r.body, "Manage your passkeys in the Platform console") || strings.Contains(r.body, "/account/security/passkey") {
		t.Errorf("security page\n%s", r.body)
	}
}
