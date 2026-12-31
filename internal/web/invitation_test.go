package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/tenancy"
)

// inviteAPI is a Service Client that creates and manages Invitations.
type inviteAPI struct {
	userAPI
	manage string // a token with memberships:manage
}

func (e *env) inviteAPI(t *testing.T, tenantID uuid.UUID) inviteAPI {
	t.Helper()
	e.allowMethods(t, tenantID, allMethods)
	svc := e.newBackend(t, tenantID, func(n *clients.NewClient) {
		n.Name = "HR System"
		n.Service.APIScopes = []string{"users:create", "memberships:manage"}
	})
	return inviteAPI{userAPI{e: e, h: e.api(t), tok: svc.token(t, "users:create")}, svc.token(t, "memberships:manage")}
}

// call returns the answer of an API call and, if it is a problem, its code.
func (a inviteAPI) call(t *testing.T, method, path string) (status int, code, body string) {
	t.Helper()
	r := httptest.NewRequest(method, path, http.NoBody)
	r.Header = bearer(a.manage)
	r.Header.Set("Idempotency-Key", uuid.NewString())
	return serveAPI(a.h, r)
}

func serveAPI(h http.Handler, r *http.Request) (status int, code, body string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var p struct{ Type string }
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	return rec.Code, p.Type[strings.LastIndex(p.Type, "/")+1:], rec.Body.String()
}

func (a inviteAPI) want(t *testing.T, method, path string, status int, code string) string {
	t.Helper()
	got, gotCode, body := a.call(t, method, path)
	if got != status || gotCode != code {
		t.Errorf("%s %s = %d %s, want %d %s", method, path, got, body, status, code)
	}
	return body
}

var linkRe = regexp.MustCompile(`/invite/[A-Za-z0-9_-]{43}`)

// link sends the queued Invitations and returns the path of the last link
// mailed to address.
func (e *env) link(t *testing.T, address string) string {
	t.Helper()
	e.sendInvitations(t)
	var link string
	for _, m := range e.sentEmails() {
		if strings.HasPrefix(m, address+"\n") {
			if l := linkRe.FindString(m); l != "" {
				link = l
			}
		}
	}
	if link == "" {
		t.Fatalf("no link was mailed to %s", address)
	}
	return link
}

// invite posts a form of the link's page, after loading it.
func (b *browser) invite(t *testing.T, link, action string, form url.Values) response {
	t.Helper()
	form.Set("csrf", csrfOf(t, b.opened(t, link)))
	return b.do(t, "POST", link+action, form, nil)
}

func (b *browser) opened(t *testing.T, link string) string {
	t.Helper()
	page := b.do(t, "GET", link, nil, nil)
	if page.status != http.StatusOK {
		t.Fatalf("GET link = %d\n%s", page.status, page.body)
	}
	return page.body
}

func (b *browser) closed(t *testing.T, name, link string) {
	t.Helper()
	page := b.do(t, "GET", link, nil, nil)
	if page.status != http.StatusGone || !strings.Contains(page.body, "not valid any more") {
		t.Errorf("%s: GET link = %d\n%s", name, page.status, page.body)
	}
}

const ownPassword = "buna kurs shiro wot"

func passwords(temporary, next string) url.Values {
	return url.Values{"temporary_password": {temporary}, "new_password": {next}, "confirm_password": {next}}
}

func answer(decision string) url.Values { return url.Values{"decision": {decision}} }

// membershipState is the state of the Memberships and Invitations of an
// address, "none" once they are gone.
func (e *env) membershipState(t *testing.T, address string) string {
	t.Helper()
	return e.queryString(t, `SELECT coalesce((SELECT a.status || ' ' || m.status || ' ' || coalesce(i.status::text, '-')
		FROM memberships m JOIN accounts a ON a.id = m.account_id LEFT JOIN invitations i ON i.membership_id = m.id
		WHERE m.tenant_id = '`+e.tenantID.String()+`' AND a.id = (SELECT account_id FROM account_identifiers WHERE value_norm = '`+address+`')), 'none')`)
}

func (e *env) event(t *testing.T, typ string, membership uuid.UUID) string {
	t.Helper()
	return e.queryString(t, `SELECT coalesce(string_agg(payload::text, ' '), '') FROM outbox_events WHERE type = '`+typ+`' AND payload->>'membership_id' = '`+membership.String()+`'`)
}

// TestInvitationNewAccount is F8 for a new person: the link activates the
// Account, shows the Invitation and is used up by accepting.
func TestInvitationNewAccount(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		app := e.newBackend(t, e.tenantID, func(n *clients.NewClient) {
			n.Type, n.Service, n.RedirectURIs = clients.TypeConfidential, nil, []string{"https://app.example.com/callback"}
		})
		_, err := clients.DefineRole(ctx, tx, app.client, clients.NewRole{Name: "field-agent"}, system)
		return err
	})
	_, member := a.create(t, byEmail("new@example.com", `,"roles":["field-agent"]`))
	link := e.link(t, "new@example.com")

	b := e.browser(t)
	page := b.opened(t, link)
	for _, want := range []string{"HR System invited you to join Login.", "field-agent", "new@example.com", "at least 10 characters"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	if strings.Contains(page, `value="accept"`) || strings.Contains(page, "temporary_password") {
		t.Errorf("the page of a new account:\n%s", page)
	}
	if am := b.do(t, "GET", link, nil, func(r *http.Request) { r.Header.Set("Accept-Language", "am") }); !strings.Contains(am.body, "ተጋብዘዋል") {
		t.Error("the page is not in Amharic")
	}
	// It cannot be accepted before the Account is activated.
	if r := b.invite(t, link, "/answer", answer("accept")); r.status != http.StatusSeeOther {
		t.Errorf("accept before activation = %d", r.status)
	}
	mismatch := passwords("", ownPassword)
	mismatch.Set("confirm_password", "other")
	for name, form := range map[string]url.Values{"short": passwords("", "short"), "breached": passwords("", "password123"), "mismatch": mismatch} {
		if r := b.invite(t, link, "/activate", form); r.status != http.StatusUnprocessableEntity {
			t.Errorf("%s password = %d", name, r.status)
		}
	}
	if got := e.membershipState(t, "new@example.com"); got != "pending pending pending" {
		t.Fatalf("before activation: %s", got)
	}

	if r := b.invite(t, link, "/activate", passwords("", ownPassword)); r.status != http.StatusSeeOther || !strings.HasSuffix(r.header.Get("Location"), link) {
		t.Fatalf("activate = %d %s", r.status, r.body)
	}
	if got := e.membershipState(t, "new@example.com"); got != "active pending pending" {
		t.Errorf("after activation: %s", got)
	}
	if n := e.count(t, `SELECT count(*) FROM account_identifiers WHERE value_norm = 'new@example.com' AND verified_at IS NOT NULL`); n != 1 {
		t.Error("the link did not verify the address")
	}
	if p := e.event(t, "membership.created", member); p != "" {
		t.Errorf("membership.created before it is accepted: %s", p)
	}

	if r := b.invite(t, link, "/answer", answer("accept")); r.status != http.StatusOK || !strings.Contains(r.body, "now a member of Login") {
		t.Fatalf("accept = %d %s", r.status, r.body)
	}
	if got := e.membershipState(t, "new@example.com"); got != "active active accepted" {
		t.Errorf("after accepting: %s", got)
	}
	if p := e.event(t, "membership.created", member); !strings.Contains(p, "account_id") || !strings.Contains(p, `"status": "active"`) {
		t.Errorf("membership.created: %q", p)
	}
	for _, action := range []string{"account.activated", "identifier.verified", "membership.created", "login.succeeded"} {
		if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1 AND actor_type = 'account' AND actor_id = subject_account_id
			AND subject_account_id = (SELECT account_id FROM account_identifiers WHERE value_norm = 'new@example.com')`, action); n != 1 {
			t.Errorf("%d audit events %s, want 1", n, action)
		}
	}
	b.closed(t, "after accepting", link)

	// The password signs in to an application now.
	c := e.browser(t)
	id := c.start(t, nil)
	if r := c.submitPassword(t, id, c.toPassword(t, id, "new@example.com"), "new@example.com", ownPassword); r.status != http.StatusSeeOther {
		t.Errorf("sign-in after accepting = %d", r.status)
	}
	if secret := strings.TrimPrefix(link, "/invite/"); strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), ownPassword) {
		t.Error("the log has the link's token or the password")
	}
}

// TestInvitationTemporaryPassword: it must be known and is replaced, and
// opens nothing by itself.
func TestInvitationTemporaryPassword(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	other, _ := e.newTenant(t, "other")
	o := e.inviteAPI(t, other)
	a.create(t, byEmail("temp@example.com", withTemp))
	link := e.link(t, "temp@example.com")
	b := e.browser(t)
	id := b.start(t, nil)
	if r := b.submitPassword(t, id, b.toPassword(t, id, "temp@example.com"), "temp@example.com", tempPassword); r.status != http.StatusOK {
		t.Errorf("sign-in with a temporary password = %d", r.status)
	}
	if !strings.Contains(b.opened(t, link), "temporary_password") {
		t.Fatal("the temporary password is not asked for")
	}
	for name, form := range map[string]url.Values{
		"none": passwords("", ownPassword), "wrong": passwords("not the password", ownPassword), "the same": passwords(tempPassword, tempPassword),
	} {
		if r := b.invite(t, link, "/activate", form); r.status != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d", name, r.status)
		}
	}
	// Another Tenant's Invitation cannot ask for a password it did not give.
	o.create(t, byEmail("temp@example.com", withTemp))
	if strings.Contains(e.browser(t).opened(t, e.link(t, "temp@example.com")), "temporary_password") {
		t.Error("another tenant's invitation asks for the temporary password")
	}
	if r := b.invite(t, link, "/activate", passwords(tempPassword, ownPassword)); r.status != http.StatusSeeOther {
		t.Fatalf("activate = %d %s", r.status, r.body)
	}
	if n := e.count(t, `SELECT count(*) FROM password_credentials WHERE must_change`); n != 0 {
		t.Error("the password must still be changed")
	}
	if ok, err := e.passwords.Verify(t.Context(), e.accountOf(t, "temp@example.com"), tempPassword); ok || err != nil {
		t.Errorf("the temporary password still works: %v %v", ok, err)
	}
}

func (e *env) accountOf(t *testing.T, address string) uuid.UUID {
	t.Helper()
	return uuid.MustParse(e.queryString(t, `SELECT account_id::text FROM account_identifiers WHERE value_norm = '`+address+`'`))
}

// TestInvitationExistingAccount: it signs in, and declining removes the
// Membership.
func TestInvitationExistingAccount(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	e.stranger(t, "known@example.com")
	for _, decision := range []string{"decline", "accept"} { // declined, they can be invited again
		_, member := a.create(t, byEmail("known@example.com", ""))
		link := e.link(t, "known@example.com")
		b := e.browser(t)
		if page := b.opened(t, link); strings.Contains(page, "new_password") || strings.Contains(page, `name="decision"`) {
			t.Fatalf("the page before sign-in:\n%s", page)
		}
		// Not answered, and not activated, without signing in.
		b.invite(t, link, "/answer", answer(decision))
		b.invite(t, link, "/activate", passwords("", "a new one for them"))
		if r := b.invite(t, link, "/sign-in", url.Values{"password": {"wrong"}}); r.status != http.StatusUnprocessableEntity {
			t.Errorf("wrong password = %d", r.status)
		}
		if got := e.membershipState(t, "known@example.com"); got != "active pending pending" {
			t.Fatalf("before sign-in: %s", got)
		}
		if r := b.invite(t, link, "/sign-in", url.Values{"password": {userPassword}}); r.status != http.StatusSeeOther {
			t.Fatalf("sign-in = %d %s", r.status, r.body)
		}
		if r := b.invite(t, link, "/answer", answer(decision)); r.status != http.StatusOK {
			t.Fatalf("%s = %d %s", decision, r.status, r.body)
		}
		b.closed(t, "after "+decision, link)
		if decision == "decline" {
			if got := e.membershipState(t, "known@example.com"); got != "none" {
				t.Errorf("after declining: %s", got)
			}
			if p := e.event(t, "membership.removed", member); !strings.Contains(p, `"reason": "declined"`) || strings.Contains(p, "account_id") {
				t.Errorf("membership.removed: %q", p)
			}
			if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'membership.removed' AND details->>'reason' = 'declined' AND actor_type = 'account'`); n != 1 {
				t.Errorf("%d audit events", n)
			}
		} else if got := e.membershipState(t, "known@example.com"); got != "active active accepted" {
			t.Errorf("after accepting: %s", got)
		}
	}
}

// TestInvitationNewPersonDeclines without making an Account first.
func TestInvitationNewPersonDeclines(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	a.create(t, byEmail("no@example.com", ""))
	b := e.browser(t)
	link := e.link(t, "no@example.com")
	if r := b.invite(t, link, "/answer", answer("decline")); r.status != http.StatusOK || !strings.Contains(r.body, "declined") {
		t.Fatalf("decline = %d %s", r.status, r.body)
	}
	b.closed(t, "after declining", link)
	if got := e.membershipState(t, "no@example.com"); got != "none" {
		t.Errorf("after declining: %s", got)
	}
}

// TestInvitationOfAnotherAccount: nobody else can answer it, with the link
// or with its ID.
func TestInvitationOfAnotherAccount(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	e.stranger(t, "known@example.com")
	for _, address := range []string{"known@example.com", "new@example.com"} {
		inv, _ := a.create(t, byEmail(address, ""))
		link := e.link(t, address)
		b := e.browser(t)
		b.signedIn(t)
		if page := b.opened(t, link); !strings.Contains(page, "signed in as "+userEmail) || strings.Contains(page, `value="accept"`) {
			t.Errorf("%s: the page for another account:\n%s", address, page)
		}
		if r := b.invite(t, link, "/answer", answer("accept")); r.status != http.StatusSeeOther {
			t.Errorf("%s: accept = %d", address, r.status)
		}
		for _, verb := range []string{"accept", "decline"} {
			if status, code, body := b.me(t, a.h, "inv_"+inv.String()+":"+verb, nil); status != 404 || code != "not_found" {
				t.Errorf("%s: %s by another account = %d %s", address, verb, status, body)
			}
		}
		if got := e.membershipState(t, address); !strings.HasSuffix(got, "pending pending") {
			t.Errorf("%s: %s", address, got)
		}
	}
	// An Account that holds the address but never proved it is not the person
	// invited.
	id := e.accountOf(t, "known@example.com")
	e.exec(t, `UPDATE account_identifiers SET verified_at = NULL WHERE account_id = $1`, id)
	inv := uuid.MustParse(e.queryString(t, `SELECT id::text FROM invitations WHERE identifier = 'known@example.com'`))
	if _, err := onboarding.New(e.d.Pool, e.passwords, e.contact.Sends).Accept(t.Context(), inv, id, system); err == nil {
		t.Error("accepted with an address that is not verified")
	}
	// Nor is a disabled one.
	e.exec(t, `UPDATE accounts SET status = 'disabled' WHERE id = $1`, id)
	e.browser(t).closed(t, "disabled account", e.link(t, "known@example.com"))
}

// TestInvitationForms: every form needs the page's token, and our origin.
func TestInvitationForms(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	a.create(t, byEmail("one@example.com", ""))
	a.create(t, byEmail("two@example.com", ""))
	one, two := e.link(t, "one@example.com"), e.link(t, "two@example.com")
	b := e.browser(t)
	csrf := csrfOf(t, b.opened(t, one))
	form := func(token string) url.Values {
		f := passwords("", ownPassword)
		f.Set("csrf", token)
		f.Set("decision", "decline")
		return f
	}
	for _, action := range []string{"/activate", "/sign-in", "/answer"} {
		for name, r := range map[string]response{
			"no token":            b.do(t, "POST", one+action, form(""), nil),
			"another link's":      b.do(t, "POST", two+action, form(csrf), nil),
			"another browser's":   e.browser(t).do(t, "POST", one+action, form(csrf), nil),
			"from another origin": b.do(t, "POST", one+action, form(csrf), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }),
		} {
			if r.status != http.StatusForbidden {
				t.Errorf("%s, %s = %d", action, name, r.status)
			}
		}
	}
	for _, link := range []string{"/invite/", "/invite/x", "/invite/" + strings.Repeat("A", 43)} {
		if r := b.do(t, "GET", link, nil, nil); r.status != http.StatusGone && r.status != http.StatusNotFound {
			t.Errorf("GET %s = %d", link, r.status)
		}
	}
	page := b.do(t, "GET", one, nil, nil)
	if page.header.Get("Cache-Control") != "no-store" || page.header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("headers %v", page.header)
	}
}

// TestInvitationExpiresAndIsResent: an expired link is refused and audited;
// sending again makes a new one; the worker marks what expired.
func TestInvitationExpiresAndIsResent(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	inv, member := a.create(t, byEmail("late@example.com", ""))
	path := "/api/v1/invitations/inv_" + inv.String()
	b := e.browser(t)
	first := e.link(t, "late@example.com")
	b.opened(t, first)

	// Resent, the earlier link stops at once, before the new one is out.
	body := a.want(t, "POST", path+"/resend", 202, "")
	if !strings.Contains(body, `"status":"pending"`) {
		t.Errorf("resend: %s", body)
	}
	b.closed(t, "replaced", first)
	second := e.link(t, "late@example.com")
	b.closed(t, "replaced, new one sent", first)
	b.opened(t, second)

	e.exec(t, `UPDATE invitations SET expires_at = now() - interval '1 second' WHERE id = $1`, inv)
	b.closed(t, "expired", second)
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'invitation.refused' AND target_id = $1 AND tenant_id = $2 AND details->>'reason' = 'expired'`, inv, e.tenantID); n != 1 {
		t.Errorf("%d audit events of the expired link", n)
	}
	if body := a.want(t, "GET", "/api/v1/invitations?status=expired", 200, ""); !strings.Contains(body, inv.String()) {
		t.Errorf("not listed as expired: %s", body)
	}
	expire := func() (n int) {
		if err := e.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error {
			var err error
			n, err = tenancy.ExpireInvitations(t.Context(), tx, time.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n, again := expire(), expire(); n != 1 || again != 0 {
		t.Errorf("marked %d, then %d, want 1 and 0", n, again)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'invitation.expired' AND target_id = $1`, inv); n != 1 {
		t.Errorf("%d audit events of the expiry", n)
	}
	b.closed(t, "marked expired", second)

	a.want(t, "POST", path+"/resend", 202, "")
	third := e.link(t, "late@example.com")
	b.opened(t, third)
	b.closed(t, "expired, new one sent", second)

	// Three a day by default, also after a day's pause.
	a.want(t, "POST", path+"/resend", 202, "")
	limited := httptest.NewRecorder()
	r := httptest.NewRequest("POST", path+"/resend", http.NoBody)
	r.Header = bearer(a.manage)
	r.Header.Set("Idempotency-Key", uuid.NewString())
	a.h.ServeHTTP(limited, r)
	if wait, err := strconv.Atoi(limited.Header().Get("Retry-After")); limited.Code != 429 || err != nil || wait < 1 || wait > 24*3600 {
		t.Errorf("limited = %d, Retry-After %q", limited.Code, limited.Header().Get("Retry-After"))
	}
	a.want(t, "POST", path+"/resend", 429, "resend_limit_reached")
	e.exec(t, `UPDATE invitations SET resends_on = resends_on - 1 WHERE id = $1`, inv)
	a.want(t, "POST", path+"/resend", 202, "")
	e.allowMethods(t, e.tenantID, `{"resend_limit_per_day":0}`)
	e.exec(t, `UPDATE invitations SET resends_on = NULL WHERE id = $1`, inv)
	a.want(t, "POST", path+"/resend", 429, "resend_limit_reached")

	// Cancelled, the link stops and the Membership is gone.
	last := e.link(t, "late@example.com")
	b.opened(t, last)
	a.want(t, "DELETE", path, 204, "")
	b.closed(t, "cancelled", last)
	if p := e.event(t, "membership.removed", member); !strings.Contains(p, `"reason": "invitation_cancelled"`) || strings.Contains(p, "account_id") {
		t.Errorf("membership.removed: %q", p)
	}
	if got := e.membershipState(t, "late@example.com"); got != "none" {
		t.Errorf("after cancelling: %s", got)
	}
	a.want(t, "DELETE", path, 404, "not_found")
	a.want(t, "POST", path+"/resend", 404, "not_found")
}

// TestInvitationAnsweredOnce: of answers and a cancel at the same time, one
// counts.
func TestInvitationAnsweredOnce(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	known := e.stranger(t, "known@example.com")
	people := onboarding.New(e.d.Pool, e.passwords, e.contact.Sends)
	for range 6 {
		inv, member := a.create(t, byEmail("known@example.com", ""))
		path := "/api/v1/invitations/inv_" + inv.String()
		var wg sync.WaitGroup
		var mu sync.Mutex
		done := map[string]int{}
		run := func(name string, ok func() bool) {
			wg.Go(func() {
				if ok() {
					mu.Lock()
					done[name]++
					mu.Unlock()
				}
			})
		}
		for range 3 {
			run("accept", func() bool { _, err := people.Accept(t.Context(), inv, known, system); return err == nil })
			run("decline", func() bool { return people.Decline(t.Context(), inv, known, system) == nil })
			run("cancel", func() bool { s, _, _ := a.call(t, "DELETE", path); return s == 204 })
		}
		wg.Wait()
		if done["accept"]+done["decline"]+done["cancel"] != 1 {
			t.Fatalf("outcomes %v, want one", done)
		}
		want := "none"
		if done["accept"] == 1 {
			want = "active active accepted"
		}
		if got := e.membershipState(t, "known@example.com"); got != want {
			t.Errorf("%v: %s", done, got)
		}
		if created, removed := e.event(t, "membership.created", member), e.event(t, "membership.removed", member); (created != "") != (done["accept"] == 1) || (removed == "") != (done["accept"] == 1) {
			t.Errorf("%v: events %q and %q", done, created, removed)
		}
		e.exec(t, `DELETE FROM memberships WHERE account_id = $1`, known)
	}
}

// TestListInvitations: pages, newest first, and only what the request gave.
func TestListInvitations(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	e.stranger(t, "p1@example.com")
	e.exec(t, `UPDATE accounts SET display_name = 'Their Own Name' WHERE id = $1`, e.accountOf(t, "p1@example.com"))
	var ids []string
	for i := range 5 {
		inv, _ := a.create(t, byEmail(fmt.Sprintf("p%d@example.com", i), ""))
		ids = append([]string{"inv_" + inv.String()}, ids...)
	}
	e.exec(t, `UPDATE invitations SET expires_at = now() WHERE identifier IN ('p0@example.com', 'p3@example.com')`)
	list := func(query string) (got []string, next string) {
		t.Helper()
		body := a.want(t, "GET", "/api/v1/invitations"+query, 200, "")
		var page struct {
			Data []struct {
				ID         string  `json:"id"`
				LastSentAt *string `json:"last_sent_at"`
			}
			NextCursor *string `json:"next_cursor"`
		}
		if err := json.Unmarshal([]byte(body), &page); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(body, "Their Own Name") || strings.Contains(body, "account") {
			t.Errorf("the list tells of the account: %s", body)
		}
		for _, i := range page.Data {
			got = append(got, i.ID)
			if i.LastSentAt != nil {
				t.Error("last_sent_at before anything was sent")
			}
		}
		if page.NextCursor != nil {
			next = *page.NextCursor
		}
		return got, next
	}
	check := func(name string, got []string, want ...string) {
		t.Helper()
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	all, next := list("")
	check("all", all, ids...)
	if next != "" {
		t.Errorf("a cursor after the last page: %s", next)
	}
	one, next := list("?limit=2")
	check("page 1", one, ids[:2]...)
	two, next := list("?limit=2&cursor=" + next)
	check("page 2", two, ids[2:4]...)
	three, next := list("?limit=2&cursor=" + next)
	check("page 3", three, ids[4])
	if next != "" {
		t.Error("a cursor after page 3")
	}
	expired, _ := list("?status=expired")
	check("expired", expired, ids[1], ids[4])
	pending, _ := list("?status=pending")
	check("pending", pending, ids[0], ids[2], ids[3])
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "cursor=x", "cursor=" + strings.Repeat("A", 22), "status=accepted"} {
		a.want(t, "GET", "/api/v1/invitations?"+q, 400, "invalid_request")
	}
	for _, id := range []string{"x", "inv_x", "mem_" + ids[0][4:], strings.ToUpper(ids[0]), "inv_" + uuid.NewString()} {
		a.want(t, "DELETE", "/api/v1/invitations/"+id, 404, "not_found")
	}
}

// me calls a /me/invitations operation as the browser's signed-in Account.
func (b *browser) me(t *testing.T, h http.Handler, path string, change func(*http.Request)) (status int, code, body string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/me/invitations/"+path, http.NoBody)
	u, _ := url.Parse(b.e.srv.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		r.AddCookie(c)
	}
	r.Header.Set("Origin", b.e.srv.URL)
	r.Header.Set("Idempotency-Key", uuid.NewString())
	if sess, err := b.e.login.RequestSession(r); err == nil {
		r.Header.Set("X-CSRF-Token", b.e.login.APICSRF(r, sess.ID))
	}
	if change != nil {
		change(r)
	}
	return serveAPI(h, r)
}

// TestMyInvitations: the /me operations take the IAM Session cookie with the
// CSRF token, and nothing else.
func TestMyInvitations(t *testing.T) {
	e := newEnv(t, fastArgon2)
	other, _ := e.newTenant(t, "other")
	a := e.inviteAPI(t, other)
	inv, member := a.create(t, byEmail(userEmail, ""))
	b := e.browser(t)
	b.signedIn(t)
	accept := "inv_" + inv.String() + ":accept"
	for name, c := range map[string]struct {
		change func(*http.Request)
		status int
		code   string
	}{
		"no session":     {func(r *http.Request) { r.Header.Del("Cookie") }, 401, "unauthenticated"},
		"a bearer token": {func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("Authorization", "Bearer "+a.manage) }, 401, "unauthenticated"},
		"no token":       {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403, "csrf_invalid"},
		"a wrong token":  {func(r *http.Request) { r.Header.Set("X-CSRF-Token", "x") }, 403, "csrf_invalid"},
		"another origin": {func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403, "csrf_invalid"},
		"no origin":      {func(r *http.Request) { r.Header.Del("Origin") }, 403, "csrf_invalid"},
		"no key":         {func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400, "idempotency_key_missing"},
	} {
		if status, code, body := b.me(t, a.h, accept, c.change); status != c.status || code != c.code {
			t.Errorf("%s = %d %s, want %d %s", name, status, body, c.status, c.code)
		}
	}
	key := func(r *http.Request) { r.Header.Set("Idempotency-Key", "one") }
	status, _, first := b.me(t, a.h, accept, key)
	for _, want := range []string{`"id":"mem_` + member.String(), `"status":"active"`, `"name":"Tenant other"`, `"slug":"other"`, `"roles":[]`} {
		if status != 200 || !strings.Contains(first, want) {
			t.Errorf("accept = %d %s, want %s", status, first, want)
		}
	}
	if status, _, again := b.me(t, a.h, accept, key); status != 200 || again != first {
		t.Errorf("the same request again = %d %s", status, again)
	}
	if status, code, _ := b.me(t, a.h, accept, nil); status != 409 || code != "invitation_expired" {
		t.Errorf("accepted twice = %d %s", status, code)
	}
	if status, code, _ := b.me(t, a.h, "inv_"+inv.String()+":decline", nil); status != 409 || code != "invitation_expired" {
		t.Errorf("declined after accepting = %d %s", status, code)
	}

	e.exec(t, `DELETE FROM memberships WHERE id = $1`, member)
	inv, member = a.create(t, byEmail(userEmail, ""))
	if status, code, _ := b.me(t, a.h, "inv_"+inv.String()+":decline", key); status != 422 || code != "idempotency_key_reused" {
		t.Errorf("a used key = %d %s", status, code)
	}
	if status, _, body := b.me(t, a.h, "inv_"+inv.String()+":decline", nil); status != 204 || body != "" {
		t.Errorf("decline = %d %s", status, body)
	}
	if p := e.event(t, "membership.removed", member); !strings.Contains(p, "declined") {
		t.Errorf("membership.removed: %q", p)
	}
}

// TestIsolationInvitations: another Tenant's Invitations cannot be seen or
// changed, and its Policy and limits do not count.
func TestIsolationInvitations(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	other, _ := e.newTenant(t, "other")
	o := e.inviteAPI(t, other)
	own, _ := a.create(t, byEmail("own@example.com", ""))
	foreign, _ := o.create(t, byEmail("foreign@example.com", ""))
	before := e.queryString(t, `SELECT i::text FROM invitations i WHERE id = '`+foreign.String()+`'`)

	body := a.want(t, "GET", "/api/v1/invitations", 200, "")
	if !strings.Contains(body, own.String()) || strings.Contains(body, foreign.String()) || strings.Contains(body, "foreign@") {
		t.Errorf("list: %s", body)
	}
	unknown := "/api/v1/invitations/inv_" + uuid.NewString()
	path := "/api/v1/invitations/inv_" + foreign.String()
	strip := func(s string) string { return regexp.MustCompile(`"instance":"[^"]*"`).ReplaceAllString(s, "") }
	for _, c := range [][2]string{{"DELETE", ""}, {"POST", "/resend"}} {
		got, want := a.want(t, c[0], path+c[1], 404, "not_found"), a.want(t, c[0], unknown+c[1], 404, "not_found")
		if strip(got) != strip(want) {
			t.Errorf("%s: another tenant's %s, one that does not exist %s", c[0], got, want)
		}
	}
	if after := e.queryString(t, `SELECT i::text FROM invitations i WHERE id = '`+foreign.String()+`'`); after != before {
		t.Errorf("the other tenant's invitation changed:\n%s\n%s", before, after)
	}
	// users:create alone manages nothing.
	low := a
	low.manage = a.tok
	low.want(t, "GET", "/api/v1/invitations", 403, "insufficient_scope")
	// The events are the owner's.
	o.want(t, "DELETE", path, 204, "")
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'membership.removed' AND tenant_id <> $1`, other); n != 0 {
		t.Errorf("%d events in another tenant", n)
	}
}

// TestIsolationMyInvitations: a signed-in Account reaches only its own, and
// answering one Tenant's leaves another's.
func TestIsolationMyInvitations(t *testing.T) {
	e := newEnv(t, fastArgon2)
	one, _ := e.newTenant(t, "one")
	two, _ := e.newTenant(t, "two")
	a, o := e.inviteAPI(t, one), e.inviteAPI(t, two)
	mine, _ := a.create(t, byEmail(userEmail, ""))
	also, _ := o.create(t, byEmail(userEmail, ""))
	theirs, _ := a.create(t, byEmail("two@example.com", ""))
	b := e.browser(t)
	b.signedIn(t)
	for _, verb := range []string{":accept", ":decline"} {
		if status, code, _ := b.me(t, a.h, "inv_"+theirs.String()+verb, nil); status != 404 || code != "not_found" {
			t.Errorf("another account's %s = %d %s", verb, status, code)
		}
	}
	if status, _, body := b.me(t, a.h, "inv_"+mine.String()+":accept", nil); status != 200 {
		t.Errorf("accept = %d %s", status, body)
	}
	if n := e.count(t, `SELECT count(*) FROM invitations i JOIN memberships m ON m.id = i.membership_id WHERE i.id = ANY($1) AND m.status = 'pending' AND i.status = 'pending'`, []uuid.UUID{also, theirs}); n != 2 {
		t.Errorf("%d of the other two are still open, want 2", n)
	}
}

// TestInvitationSuspendedTenant: its links do not work.
func TestInvitationSuspendedTenant(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	a.create(t, byEmail("p@example.com", ""))
	link := e.link(t, "p@example.com")
	e.exec(t, `UPDATE tenants SET status = 'suspended' WHERE id = $1`, e.tenantID)
	e.browser(t).closed(t, "suspended tenant", link)
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'invitation.refused'`); n != 0 {
		t.Error("the link was audited as expired")
	}
}

// TestActivateAtOnce: two tabs activating make one password.
func TestActivateAtOnce(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.inviteAPI(t, e.tenantID)
	a.create(t, byEmail("p@example.com", ""))
	token := strings.TrimPrefix(e.link(t, "p@example.com"), "/invite/")
	people := onboarding.New(e.d.Pool, e.passwords, e.contact.Sends)
	inv, err := people.Open(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() { errs[i] = people.Activate(t.Context(), inv, fmt.Sprintf("%s %d", ownPassword, i), "", system) })
	}
	wg.Wait()
	won := -1
	for i, err := range errs {
		if err == nil && won < 0 {
			won = i
		} else if err == nil || !onboarding.Closed(err) {
			t.Errorf("activation %d: %v", i, err)
		}
	}
	if ok, _ := e.passwords.Verify(t.Context(), inv.AccountID, fmt.Sprintf("%s %d", ownPassword, won)); !ok {
		t.Errorf("the password of activation %d does not work", won)
	}
	// Once the Invitation is cancelled, a page still open activates nothing.
	a.create(t, byEmail("q@example.com", ""))
	open, err := people.Open(t.Context(), strings.TrimPrefix(e.link(t, "q@example.com"), "/invite/"))
	if err != nil {
		t.Fatal(err)
	}
	a.want(t, "DELETE", "/api/v1/invitations/inv_"+open.ID.String(), 204, "")
	if err := people.Activate(t.Context(), open, ownPassword, "", system); !onboarding.Closed(err) {
		t.Errorf("activation after a cancel: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM accounts WHERE id = $1 AND status = 'pending'`, open.AccountID); n != 1 {
		t.Error("the account was activated")
	}
}
