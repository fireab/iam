package web_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/mfa/passkeytest"
	"github.com/fireab/iam/internal/tenancy"
)

// openPortal signs in to the account portal and returns where it leads.
func (b *browser) openPortal(t *testing.T, next, password string) response {
	t.Helper()
	page := b.do(t, "GET", "/account/sign-in?next="+url.QueryEscape(next), nil, nil)
	return b.do(t, "POST", "/account/sign-in", url.Values{
		"csrf": {csrfOf(t, page.body)}, "next": {next}, "identifier": {userEmail}, "password": {password},
	}, nil)
}

// form posts a form of the portal, with the token of its page.
func (b *browser) form(t *testing.T, path string, form url.Values) response {
	t.Helper()
	page := b.do(t, "GET", "/account/security", nil, nil)
	form.Set("csrf", csrfOf(t, page.body))
	return b.do(t, "POST", path, form, nil)
}

// goes checks that a form worked and says so on its page.
func (b *browser) goes(t *testing.T, r response, to, says string) {
	t.Helper()
	loc := strings.TrimPrefix(r.header.Get("Location"), b.e.srv.URL)
	if r.status != http.StatusSeeOther || loc != to {
		t.Fatalf("= %d to %q, want %q\n%s", r.status, loc, to, r.body)
	}
	if says != "" {
		if page := b.do(t, "GET", loc, nil, nil); page.status != 200 || !strings.Contains(page.body, says) {
			t.Fatalf("%s = %d without %q\n%s", loc, page.status, says, page.body)
		}
	}
}

func (r response) refused(t *testing.T, says string) {
	t.Helper()
	if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, says) {
		t.Fatalf("= %d without %q\n%s", r.status, says, r.body)
	}
}

var idRe = regexp.MustCompile(`name="id" value="([^"]+)"`)

var portalPaths = []string{"/account", "/account/identifiers", "/account/security", "/account/sessions", "/account/tenants", "/account/consents", "/account/activity", "/account/delete"}

func TestPortalSignIn(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	for _, path := range portalPaths {
		if r := b.do(t, "GET", path, nil, nil); r.status != 303 || !strings.HasPrefix(r.header.Get("Location"), e.srv.URL+"/account/sign-in?next=") {
			t.Errorf("%s signed out = %d %s", path, r.status, r.header.Get("Location"))
		}
	}
	b.openPortal(t, "security", "wrong password").refused(t, "incorrect")
	b.goes(t, b.openPortal(t, "//evil.example", userPassword), "/account", userEmail)
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action IN ('login.failed', 'login.succeeded') AND details->>'via' = 'account_portal'`); n != 2 {
		t.Errorf("%d sign-ins audited, want 2", n)
	}
	b.goes(t, b.do(t, "GET", "/account/sign-in?next=sessions", nil, nil), "/account/sessions", "this device")

	// A form needs the token of this session's pages, from our own origin.
	if r := b.do(t, "POST", "/account/sessions/end-all", url.Values{}, nil); r.status != http.StatusForbidden {
		t.Errorf("without a token = %d", r.status)
	}
	other := e.browser(t)
	other.openPortal(t, "", userPassword)
	stolen := csrfOf(t, other.do(t, "GET", "/account", nil, nil).body)
	if r := b.do(t, "POST", "/account/sessions/end-all", url.Values{"csrf": {stolen}}, nil); r.status != http.StatusForbidden {
		t.Errorf("with another browser's token = %d", r.status)
	}
	b.goes(t, b.form(t, "/account/sign-out", url.Values{}), "/account/sign-in?done=signed_out", "You are signed out")
	if r := b.do(t, "GET", "/account", nil, nil); r.status != 303 {
		t.Errorf("after signing out = %d", r.status)
	}
	if r := other.do(t, "GET", "/account", nil, nil); r.status != 200 {
		t.Errorf("the other browser = %d", r.status)
	}
}

// TestPortalPages: every page in both languages, with the strict CSP and
// without a missing text.
func TestPortalPages(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	b.openPortal(t, "", userPassword)
	for locale, word := range map[string]string{"en": "Devices", "am": "መሣሪያዎች"} {
		r := b.form(t, "/account/profile", url.Values{"name": {"Ana <b>Bekele</b>"}, "locale": {locale}})
		b.goes(t, r, "/account?done=profile", "Ana &lt;b&gt;Bekele")
		for _, path := range portalPaths {
			page := b.do(t, "GET", path, nil, nil)
			if page.status != 200 || !strings.Contains(page.body, `<html lang="`+locale+`">`) || !strings.Contains(page.body, word) {
				t.Errorf("%s in %s = %d\n%s", path, locale, page.status, page.body)
			}
			if csp := page.header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
				t.Errorf("%s: CSP %q", path, csp)
			}
			if inlineScriptRe.MatchString(page.body) || strings.Contains(page.body, " style=") || strings.Contains(page.body, " onclick=") {
				t.Errorf("%s has inline script or style", path)
			}
			if m := regexp.MustCompile(`>\s*(account|activity|login)\.[a-z_.]+`).FindString(page.body); m != "" {
				t.Errorf("%s in %s misses a text: %s", path, locale, m)
			}
		}
	}
	b.form(t, "/account/profile", url.Values{"locale": {"fr"}}).refused(t, "200")
	// No choice: the browser's again.
	b.goes(t, b.form(t, "/account/profile", url.Values{"locale": {""}}), "/account?done=profile", "")
	r := b.do(t, "GET", "/account", nil, func(r *http.Request) { r.Header.Set("Accept-Language", "am") })
	if !strings.Contains(r.body, `<html lang="am">`) {
		t.Errorf("without a choice: %.100s", r.body)
	}
}

// TestPortalTexts: every text the pages name exists in both languages.
func TestPortalTexts(t *testing.T) {
	read := func(locale string) map[string]string {
		raw, err := os.ReadFile(filepath.Join("locales", "active."+locale+".json"))
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	en, am := read("en"), read("am")
	var ids []string
	for id := range en {
		ids = append(ids, id)
	}
	for _, a := range account.ActivityActions {
		ids = append(ids, "activity."+a)
	}
	files, _ := filepath.Glob("templates/portal*.html")
	sources, _ := filepath.Glob("portal*.go")
	sources = slices.DeleteFunc(sources, func(f string) bool { return strings.HasSuffix(f, "_test.go") })
	idIn := regexp.MustCompile(`"((?:account|login|activity)\.[a-z_.]+[a-z])"`)
	for _, f := range append(files, sources...) {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range idIn.FindAllStringSubmatch(string(raw), -1) {
			ids = append(ids, m[1])
		}
	}
	for _, s := range []string{"active", "pending"} {
		ids = append(ids, "account.tenants."+s)
	}
	for _, id := range ids {
		if en[id] == "" || am[id] == "" {
			t.Errorf("%s: en %q, am %q", id, en[id], am[id])
		}
	}
}

func TestPortalIdentifiers(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	b.openPortal(t, "", userPassword)
	only := match(t, idRe, b.do(t, "GET", "/account/identifiers", nil, nil).body)
	b.form(t, "/account/identifiers/remove", url.Values{"id": {only}}).refused(t, "only verified")
	b.form(t, "/account/identifiers/add", url.Values{"kind": {"phone"}, "value": {"12"}}).refused(t, "phone number")

	page := b.form(t, "/account/identifiers/add", url.Values{"kind": {"phone"}, "value": {"0911 234 567"}})
	verification := match(t, regexp.MustCompile(`name="verification" value="([^"]+)"`), page.body)
	_, code := e.out.lastSMS(t, 1)
	b.form(t, "/account/identifiers/verify", url.Values{"verification": {verification}, "code": {wrongCode(code)}}).refused(t, verification)
	// Asking again too soon keeps the form of the code that is on its way.
	b.form(t, "/account/identifiers/add", url.Values{"kind": {"phone"}, "value": {userPhone}, "verification": {verification}}).refused(t, verification)
	b.goes(t, b.form(t, "/account/identifiers/verify", url.Values{"verification": {verification}, "code": {code[:3] + " " + code[3:]}}),
		"/account/identifiers?done=identifier_added", userPhone[1:])

	b.form(t, "/account/identifiers/username", url.Values{"username": {"1abc"}}).refused(t, "starting with a letter")
	b.goes(t, b.form(t, "/account/identifiers/username", url.Values{"username": {"ana"}}), "/account/identifiers?done=username", "<strong>ana</strong>")
	b.goes(t, b.form(t, "/account/identifiers/remove", url.Values{"id": {only}}), "/account/identifiers?done=identifier_removed", userPhone[1:])
	if r := b.do(t, "GET", "/account/identifiers", nil, nil); strings.Contains(r.body, userEmail) {
		t.Error("the removed address is still shown")
	}
}

// TestPortalConfirm: a change needs a recent sign-in and the second factor.
func TestPortalConfirm(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	b.openPortal(t, "", userPassword)
	page := b.form(t, "/account/security/totp", url.Values{})
	id, secret := match(t, idRe, page.body), match(t, secretRe, page.body)
	b.form(t, "/account/security/totp/confirm", url.Values{"id": {id}, "code": {"000000"}}).refused(t, secret)
	codes := b.form(t, "/account/security/totp/confirm", url.Values{"id": {id}, "code": {totpAt(t, secret, 0)}})
	recovery := codeItemRe.FindAllStringSubmatch(codes.body, -1)
	if codes.status != 200 || len(recovery) != 10 {
		t.Fatalf("enrolled = %d\n%s", codes.status, codes.body)
	}

	// Old sign-in, second factor passed: the password is enough.
	e.age(t)
	page = b.do(t, "GET", "/account/security", nil, nil)
	if !strings.Contains(page.body, "/account/confirm?next=security") || strings.Contains(page.body, `action="/account/security/totp"`) || !strings.Contains(page.body, `action="/account/security/password"`) {
		t.Errorf("not locked:\n%s", page.body)
	}
	b.goes(t, b.form(t, "/account/security/recovery-codes", url.Values{}), "/account/confirm?next=security", "Enter your password")
	b.form(t, "/account/confirm/password", url.Values{"next": {"security"}, "password": {"wrong"}}).refused(t, "incorrect")
	b.goes(t, b.form(t, "/account/confirm/password", url.Values{"next": {"security"}, "password": {userPassword}}), "/account/confirm?next=security", "")
	b.goes(t, b.do(t, "GET", "/account/confirm?next=security", nil, nil), "/account/security?done=confirmed", `action="/account/security/totp"`)

	// Another browser with only the password.
	thief := e.browser(t)
	thief.openPortal(t, "", userPassword)
	thief.goes(t, thief.form(t, "/account/security/totp/remove", url.Values{"id": {id}}), "/account/confirm?next=security", "authenticator app")
	thief.goes(t, thief.form(t, "/account/security/password", url.Values{"current_password": {userPassword}, "new_password": {newPassword}, "confirm_password": {newPassword}}),
		"/account/confirm?next=security", "")
	thief.goes(t, thief.form(t, "/account/delete", url.Values{}), "/account/confirm?next=delete", "")
	thief.form(t, "/account/confirm/recovery", url.Values{"next": {"delete"}, "recovery_code": {"AAAAA-AAAAA"}}).refused(t, "not valid")
	thief.goes(t, thief.form(t, "/account/confirm/recovery", url.Values{"next": {"delete"}, "recovery_code": {recovery[0][1]}}), "/account/confirm?next=delete", "")
	thief.goes(t, thief.do(t, "GET", "/account/confirm?next=delete", nil, nil), "/account/delete?done=confirmed", `action="/account/delete"`)
	if e.auditedOwn(t, "login.reauthenticated") != 1 {
		t.Error("confirming is not audited")
	}

	// Changing the password signs the other browser out.
	b.form(t, "/account/security/password", url.Values{"current_password": {userPassword}, "new_password": {newPassword}, "confirm_password": {"x"}}).refused(t, "not the same")
	b.goes(t, b.form(t, "/account/security/password", url.Values{"current_password": {userPassword}, "new_password": {newPassword}, "confirm_password": {newPassword}}),
		"/account/security?done=password", "Your password is changed")
	if r := thief.do(t, "GET", "/account", nil, nil); r.status != 303 {
		t.Errorf("the other browser after the change = %d", r.status)
	}
	b.goes(t, b.form(t, "/account/security/totp/remove", url.Values{"id": {id}}), "/account/security?done=factor_removed", "removed")
}

func TestPortalPasskey(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	b.openPortal(t, "", userPassword)
	key := passkeytest.New(e.srv.URL, rpID)
	ceremony := func(b *browser, path, page string) (string, any, string) {
		t.Helper()
		csrf := csrfOf(t, b.do(t, "GET", page, nil, nil).body)
		id, o := b.passkeyOptions(t, path, "", csrf)
		return id, o, csrf
	}
	id, o, csrf := ceremony(b, "/account/security/passkey/options", "/account/security")
	b.goes(t, b.do(t, "POST", "/account/security/passkey", url.Values{"csrf": {csrf}, "ceremony": {id}, "credential": {string(key.Create(t, o))}}, nil),
		"/account/security?done=passkey", "passkey is added")

	// It signs in alone, bound to the browser that asked.
	other := e.browser(t)
	id, o, csrf = ceremony(other, "/account/sign-in/passkey/options", "/account/sign-in")
	form := url.Values{"csrf": {csrf}, "next": {"security"}, "ceremony": {id}, "credential": {string(key.Get(t, o))}}
	other.goes(t, other.do(t, "POST", "/account/sign-in/passkey", form, nil), "/account/security", `action="/account/security/totp"`)
	other.form(t, "/account/sign-in/passkey", form).refusedPasskey(t)

	// It is also all that a change needs, however old the sign-in.
	e.age(t)
	id, o, csrf = ceremony(b, "/account/confirm/passkey/options", "/account/confirm?next=security")
	b.goes(t, b.do(t, "POST", "/account/confirm/passkey", url.Values{"csrf": {csrf}, "next": {"security"}, "ceremony": {id}, "credential": {string(key.Get(t, o))}}, nil),
		"/account/confirm?next=security", "")
	b.goes(t, b.do(t, "GET", "/account/confirm?next=security", nil, nil), "/account/security?done=confirmed", "")

	// Not recent any more: the script is told where to go.
	e.age(t)
	csrf = csrfOf(t, b.do(t, "GET", "/account/security", nil, nil).body)
	r := b.do(t, "POST", "/account/security/passkey/options", url.Values{"csrf": {csrf}}, nil)
	if r.status != 200 || !strings.Contains(r.body, `"next":"`+e.srv.URL+`/account/confirm?next=security"`) {
		t.Errorf("options = %d %s", r.status, r.body)
	}
}

// refusedPasskey: the token of a signed-in page is not that of the sign-in one.
func (r response) refusedPasskey(t *testing.T) {
	t.Helper()
	if r.status != http.StatusForbidden && r.status != http.StatusUnprocessableEntity {
		t.Errorf("a used ceremony = %d", r.status)
	}
}

func TestPortalSMS(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.addPhone(t, e.acct.ID, userPhone)
	b := e.browser(t)
	b.openPortal(t, "", userPassword)
	page := b.do(t, "GET", "/account/security", nil, nil)
	b.goes(t, b.form(t, "/account/security/sms", url.Values{"id": {match(t, idRe, page.body)}}), "/account/security?done=sms", "/account/confirm?next=security")
	for _, path := range []string{"/account/security", "/account/identifiers"} { // nor is it told to who knows the password only
		if page := b.do(t, "GET", path, nil, nil); page.status != 200 || strings.Contains(page.body, "911234") {
			t.Errorf("%s shows the phone", path)
		}
	}
	page = b.do(t, "GET", "/account/confirm?next=security", nil, nil)
	if strings.Contains(page.body, "911234") || !strings.Contains(page.body, "•567") {
		t.Errorf("the phone is not masked:\n%s", page.body)
	}
	if r := b.form(t, "/account/confirm/sms/send", url.Values{"next": {"security"}}); r.status != 200 || !strings.Contains(r.body, `action="/account/confirm/sms"`) {
		t.Fatalf("send = %d\n%s", r.status, r.body)
	}
	_, code := e.out.lastSMS(t, 1)
	b.form(t, "/account/confirm/sms", url.Values{"next": {"security"}, "code": {wrongCode(code)}}).refused(t, "not valid")
	b.goes(t, b.form(t, "/account/confirm/sms", url.Values{"next": {"security"}, "code": {code}}), "/account/confirm?next=security", "")
	b.goes(t, b.form(t, "/account/security/sms/remove", url.Values{}), "/account/security?done=factor_removed", "Send codes to")
}

func TestPortalSessionsAndTenants(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b, other := e.browser(t), e.browser(t)
	b.openPortal(t, "", userPassword)
	tok := other.exchange(t, other.code(t, "openid offline_access"))
	page := b.do(t, "GET", "/account/sessions", nil, nil)
	ids := idRe.FindAllStringSubmatch(page.body, -1)
	if len(ids) != 2 {
		t.Fatalf("%d sessions listed\n%s", len(ids), page.body)
	}
	current := e.query(t, `SELECT id::text FROM iam_sessions WHERE account_id = $1 ORDER BY id LIMIT 1`, e.acct.ID)
	i := slices.IndexFunc(ids, func(m []string) bool { return m[1] != current })
	b.goes(t, b.form(t, "/account/sessions/end", url.Values{"id": {ids[i][1]}}), "/account/sessions?done=session", "signed out")
	if r := other.refresh(t, tok.RefreshToken); r.status == 200 {
		t.Error("the ended session's Grant still refreshes")
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'logout.backchannel'`); n != 1 {
		t.Errorf("%d back-channel logouts, want 1", n)
	}

	// Invitations are answered, and a Membership is left.
	e.inviteTo(t, "beta")
	page = b.do(t, "GET", "/account/tenants", nil, nil)
	invitation := regexp.MustCompile(`action="/account/tenants/answer">.*?name="id" value="([^"]+)"`)
	b.goes(t, b.form(t, "/account/tenants/answer", url.Values{"id": {match(t, invitation, page.body)}, "decision": {"accept"}}), "/account/tenants?done=accepted", "You joined")
	e.inviteTo(t, "gamma")
	page = b.do(t, "GET", "/account/tenants", nil, nil)
	b.goes(t, b.form(t, "/account/tenants/answer", url.Values{"id": {match(t, invitation, page.body)}, "decision": {"decline"}}), "/account/tenants?done=declined", "declined")
	e.age(t)
	if page = b.do(t, "GET", "/account/tenants", nil, nil); strings.Contains(page.body, "/account/tenants/leave") || !strings.Contains(page.body, "/account/confirm?next=tenants") {
		t.Error("leaving is offered after an old sign-in")
	}
	b.form(t, "/account/confirm/password", url.Values{"next": {"tenants"}, "password": {userPassword}})
	mem := e.query(t, `SELECT id::text FROM memberships WHERE account_id = $1 AND tenant_id = $2`, e.acct.ID, e.tenantID)
	b.goes(t, b.form(t, "/account/tenants/leave", url.Values{"id": {mem}}), "/account/tenants?done=left", "You left")
	b.form(t, "/account/tenants/leave", url.Values{"id": {mem}}).refused(t, "not possible any more")
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'membership.removed' AND payload->>'reason' = 'left'`); n != 1 {
		t.Errorf("%d membership.removed, want 1", n)
	}
	page = b.do(t, "GET", "/account/activity", nil, nil)
	for _, want := range []string{"Left or removed from an organization", "Sign-in", "Signed out"} {
		if !strings.Contains(page.body, want) {
			t.Errorf("the activity misses %q", want)
		}
	}
	b.goes(t, b.form(t, "/account/sessions/end-all", url.Values{}), "/account/sign-in?done=signed_out", "")
}

// inviteTo invites the Account to a new Tenant.
func (e *env) inviteTo(t *testing.T, slug string) {
	t.Helper()
	ctx := t.Context()
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ten, err := tenancy.CreateTenant(ctx, tx, slug, slug, system)
		if err != nil {
			return err
		}
		m, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
			TenantID: ten.ID, AccountID: e.acct.ID, Status: tenancy.MembershipPending, AddedVia: tenancy.AddedViaInvitation,
		}, system)
		if err != nil {
			return err
		}
		_, err = tenancy.Invite(ctx, tx, tenancy.NewInvitation{Membership: m, Channel: "email", Method: "email_link", Identifier: userEmail, TTL: time.Hour}, system)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// query returns one text value.
func (e *env) query(t *testing.T, sql string, args ...any) string {
	t.Helper()
	var v string
	if err := e.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error { return tx.QueryRow(t.Context(), sql, args...).Scan(&v) }); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestPortalDeleteAndKeep: docs/04 F15.
func TestPortalDeleteAndKeep(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	b.openPortal(t, "", userPassword)
	if r := b.form(t, "/account/delete", url.Values{}); r.status != 200 || !strings.Contains(r.body, "Your data is deleted on") {
		t.Fatalf("delete = %d\n%s", r.status, r.body)
	}
	if r := b.do(t, "GET", "/account", nil, nil); r.status != 303 {
		t.Errorf("still signed in: %d", r.status)
	}

	// Wrong passwords learn nothing; the right one is offered the way back, on
	// the portal and in a Client's sign-in.
	b.openPortal(t, "", "wrong").refused(t, "incorrect")
	ticket := regexp.MustCompile(`name="ticket" value="([^"]+)"`)
	page := b.openPortal(t, "", userPassword)
	if page.status != 200 || page.header.Get("Set-Cookie") != "" {
		t.Fatalf("sign-in while being deleted = %d", page.status)
	}
	keep := url.Values{"csrf": {csrfOf(t, page.body)}, "ticket": {match(t, ticket, page.body)}}

	id := b.start(t, nil)
	page = b.submitPassword(t, id, b.toPassword(t, id, userEmail), userEmail, userPassword)
	if !strings.Contains(page.body, `<p class="brand"><span>Login</span>`) {
		t.Errorf("in a Tenant Client's sign-in the page has no branding:\n%s", page.body)
	}
	client := url.Values{"csrf": {csrfOf(t, page.body)}, "ticket": {match(t, ticket, page.body)}, "authRequest": {id}}
	b.goes(t, b.do(t, "POST", "/account/keep", client, nil), "/login?authRequest="+url.QueryEscape(id), `name="identifier"`)
	if e.auditedOwn(t, "account.deletion_cancelled") != 1 {
		t.Error("keeping it is not audited")
	}
	for name, form := range map[string]url.Values{"a used ticket": client, "a ticket of an Account that is kept": keep} {
		if r := b.do(t, "POST", "/account/keep", form, nil); r.status != http.StatusGone {
			t.Errorf("%s = %d", name, r.status)
		}
	}
	b.goes(t, b.openPortal(t, "tenants", userPassword), "/account/tenants", "do not belong to any")

	// After 14 days it is too late.
	b.form(t, "/account/delete", url.Values{})
	e.exec(t, `UPDATE accounts SET deletion_requested_at = now() - interval '14 days 1 minute' WHERE id = $1`, e.acct.ID)
	page = b.openPortal(t, "", userPassword)
	if r := b.do(t, "POST", "/account/keep", url.Values{"csrf": {csrfOf(t, page.body)}, "ticket": {match(t, ticket, page.body)}}, nil); r.status != http.StatusGone {
		t.Errorf("after 14 days = %d", r.status)
	}
}

// TestPortalTemporaryPassword: it is replaced before anything else.
func TestPortalTemporaryPassword(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.exec(t, `UPDATE password_credentials SET must_change = true WHERE account_id = $1`, e.acct.ID)
	b := e.browser(t)
	b.goes(t, b.openPortal(t, "", userPassword), "/account", "")
	b.goes(t, b.do(t, "GET", "/account", nil, nil), "/account/security", "Your password is temporary")
	b.goes(t, b.form(t, "/account/profile", url.Values{"name": {"x"}, "locale": {"en"}}), "/account/security", "")
	b.goes(t, b.form(t, "/account/security/password", url.Values{"current_password": {userPassword}, "new_password": {newPassword}, "confirm_password": {newPassword}}),
		"/account/security?done=password", "")
	if r := b.do(t, "GET", "/account", nil, nil); r.status != 200 {
		t.Errorf("after the change = %d", r.status)
	}
}
