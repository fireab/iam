package web_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notice"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
)

const newPassword = "sidist kilo buna bet"

var (
	eightDigits = regexp.MustCompile(`\b\d{8}\b`)
	ticketRe    = regexp.MustCompile(`name="ticket" value="([^"]+)"`)
)

// sentEmails waits for the reset codes under way and returns every email.
func (e *env) sentEmails() []string {
	e.resets.Wait()
	e.out.mu.Lock()
	defer e.out.mu.Unlock()
	var out []string
	for _, m := range e.out.email {
		out = append(out, m.To+"\n"+m.Subject+"\n"+m.Text)
	}
	return out
}

// askReset opens the reset page (for the sign-in request id, or none) and
// asks for a code.
func (b *browser) askReset(t *testing.T, id, identifier string) (response, string) {
	t.Helper()
	page := b.do(t, "GET", "/login/reset?authRequest="+url.QueryEscape(id), nil, nil)
	if page.status != http.StatusOK {
		t.Fatalf("reset page = %d", page.status)
	}
	csrf := csrfOf(t, page.body)
	return b.post(t, "/login/reset/send", id, csrf, url.Values{"identifier": {identifier}}), csrf
}

// reset runs a whole reset by email and returns the last page.
func (b *browser) reset(t *testing.T, id, password string) response {
	t.Helper()
	_, csrf := b.askReset(t, id, userEmail)
	mails := b.e.sentEmails()
	if len(mails) == 0 {
		t.Fatal("no code sent")
	}
	code := eightDigits.FindString(mails[len(mails)-1])
	r := b.post(t, "/login/reset/code", id, csrf, url.Values{"identifier": {userEmail}, "code": {code}})
	if r.status != http.StatusOK {
		t.Fatalf("right code = %d\n%s", r.status, r.body)
	}
	return b.post(t, "/login/reset/password", id, csrf, url.Values{
		"ticket": {match(t, ticketRe, r.body)}, "new_password": {password}, "confirm_password": {password},
	})
}

func TestPasswordReset(t *testing.T) {
	se := newStepUpEnv(t)
	device := se.browser(t)
	se.enter(t, device, "login", nil)

	b := se.browser(t)
	id := b.start(t, url.Values{"tenant": {"login"}})
	if pw := b.toPassword(t, id, userEmail); !strings.Contains(pw.body, "/login/reset?authRequest=") {
		t.Error("the password page has no reset link")
	}
	sent, csrf := b.askReset(t, id, "ANA@example.com")
	mails := se.sentEmails()
	if sent.status != http.StatusOK || len(mails) != 1 || !strings.HasPrefix(mails[0], userEmail+"\nReset your password") || !strings.Contains(mails[0], "15 minutes") {
		t.Fatalf("send = %d, mails %q", sent.status, mails)
	}
	code := eightDigits.FindString(mails[0])
	verify := func(code string) response {
		return b.post(t, "/login/reset/code", id, csrf, url.Values{"identifier": {userEmail}, "code": {code}})
	}
	if r := verify("00000000"); r.status != http.StatusUnprocessableEntity {
		t.Errorf("wrong code = %d", r.status)
	}
	page := verify(code[:4] + " " + code[4:])
	// Beta, one of the Account's Tenants, asks for 12 characters.
	if page.status != http.StatusOK || !strings.Contains(page.body, "at least 12 characters") {
		t.Fatalf("right code = %d\n%s", page.status, page.body)
	}
	if r := verify(code); r.status != http.StatusUnprocessableEntity {
		t.Errorf("the code worked twice: %d", r.status)
	}

	ticket := match(t, ticketRe, page.body)
	set := func(password, confirm string) response {
		return b.post(t, "/login/reset/password", id, csrf, url.Values{"ticket": {ticket}, "new_password": {password}, "confirm_password": {confirm}})
	}
	// A refused password does not cost the ticket.
	for name, r := range map[string]response{
		"mismatch": set(newPassword, "something else"), "short": set("elevenchars", "elevenchars"), "breached": set("password1234", "password1234"),
	} {
		if r.status != http.StatusUnprocessableEntity || match(t, ticketRe, r.body) != ticket {
			t.Errorf("%s = %d", name, r.status)
		}
	}
	done := set(newPassword, newPassword)
	if done.status != http.StatusOK || !strings.Contains(done.body, "Your password is changed") || !strings.Contains(done.body, `href="/login?authRequest=`) {
		t.Fatalf("reset = %d\n%s", done.status, done.body)
	}
	if r := set("another password", "another password"); r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "has expired") {
		t.Errorf("the ticket worked twice: %d", r.status)
	}

	// Signed out everywhere, not signed in here, and the new password works.
	for name, br := range map[string]*browser{"other device": device, "this browser": b} {
		next := br.start(t, url.Values{"tenant": {"login"}})
		if r := br.do(t, "GET", "/login?authRequest="+url.QueryEscape(next), nil, nil); r.status != http.StatusOK {
			t.Errorf("%s still has a session: %d", name, r.status)
		}
	}
	pw := b.toPassword(t, id, userEmail)
	if r := b.submitPassword(t, id, pw, userEmail, userPassword); r.status != http.StatusOK {
		t.Errorf("the old password still works: %d", r.status)
	}
	if r := b.submitPassword(t, id, pw, userEmail, newPassword); !isCallback(r.header.Get("Location")) {
		t.Errorf("new password = %d %s", r.status, r.header.Get("Location"))
	}

	ctx := context.Background()
	_ = se.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		for what, q := range map[string]string{
			"request audited": `SELECT count(*) = 1 FROM audit_events WHERE action = 'password.reset_requested' AND subject_account_id = $1`,
			"wrong audited":   `SELECT count(*) = 2 FROM audit_events WHERE action = 'password.reset_failed' AND subject_account_id IS NULL AND $1::uuid IS NOT NULL`,
			"change audited":  `SELECT count(*) = 1 FROM audit_events WHERE action = 'credential.changed' AND subject_account_id = $1 AND details->>'reset' = 'true'`,
			"webhook event":   `SELECT count(*) > 0 FROM outbox_events WHERE type = 'credential.changed' AND payload->>'account_id' = $1::text`,
			"notice":          `SELECT count(*) = 1 FROM outbox_events WHERE type = 'account.security_notice' AND payload->>'notice' = 'password_reset' AND payload->>'account_id' = $1::text`,
			"no address":      `SELECT count(*) = 0 FROM audit_events WHERE strpos(details::text, 'ana@') > 0 AND $1::uuid IS NOT NULL`,
		} {
			var ok bool
			if err := tx.QueryRow(ctx, q, se.acct.ID).Scan(&ok); err != nil || !ok {
				t.Errorf("%s: %v %v", what, ok, err)
			}
		}
		return nil
	})
}

// TestResetEndsOtherProofs: a reset stops the tickets and codes someone else
// got for the same Account before it, by the same or another Identifier.
func TestResetEndsOtherProofs(t *testing.T) {
	se := newStepUpEnv(t)
	se.addPhone(t, se.acct.ID, userPhone)
	thief, owner := se.browser(t), se.browser(t)

	_, csrf := thief.askReset(t, "", userEmail)
	code := eightDigits.FindString(se.sentEmails()[0])
	page := thief.post(t, "/login/reset/code", "", csrf, url.Values{"identifier": {userEmail}, "code": {code}})
	ticket := match(t, ticketRe, page.body)
	thief.askReset(t, "", userPhone)
	se.resets.Wait()
	pending := eightDigits.FindString(se.out.sms[0].Text)

	if r := owner.reset(t, "", newPassword); r.status != http.StatusOK {
		t.Fatalf("owner's reset = %d", r.status)
	}
	r := thief.post(t, "/login/reset/password", "", csrf, url.Values{"ticket": {ticket}, "new_password": {"thief's own password"}, "confirm_password": {"thief's own password"}})
	if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "has expired") {
		t.Errorf("the other ticket still works: %d", r.status)
	}
	r = thief.post(t, "/login/reset/code", "", csrf, url.Values{"identifier": {userPhone}, "code": {pending}})
	if r.status != http.StatusUnprocessableEntity {
		t.Errorf("the other code still works: %d", r.status)
	}
	if ok, err := se.passwords.Verify(context.Background(), se.acct.ID, newPassword); err != nil || !ok {
		t.Errorf("the owner's password is gone: %v %v", ok, err)
	}

	// Every verified Identifier is told, the phone too.
	d := events.NewDispatcher(se.d.Pool)
	d.Handle(session.EventSecurityNotice, notice.New(se.contact).Handle)
	if _, err := d.DispatchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	mails := se.sentEmails()
	if last := mails[len(mails)-1]; !strings.Contains(last, "Your password was changed") {
		t.Errorf("last email: %q", last)
	}
	if n := len(se.out.sms); n != 2 || !strings.Contains(se.out.sms[1].Text, "Your password was reset") {
		t.Errorf("sms: %+v", se.out.sms)
	}
}

// TestResetTellsNothing: an unknown, an unverified, a disabled and a known
// Identifier get the same pages, and only the known one a message.
func TestResetTellsNothing(t *testing.T) {
	e := newEnv(t, fastArgon2)
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		if _, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: "unverified@example.com", Status: identity.StatusActive}, system); err != nil {
			return err
		}
		acc, ident, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: "disabled@example.com", Status: identity.StatusActive}, system)
		if err != nil {
			return err
		}
		if _, err := identity.MarkVerified(ctx, tx, ident.ID, system); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE accounts SET status = 'disabled' WHERE id = $1`, acc.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var pages []string
	for _, address := range []string{userEmail, "nobody@example.com", "unverified@example.com", "disabled@example.com"} {
		b := e.browser(t)
		sent, csrf := b.askReset(t, "", address)
		again := b.post(t, "/login/reset/send", "", csrf, url.Values{"identifier": {address}})
		all := []response{sent, again}
		for range 5 {
			all = append(all, b.post(t, "/login/reset/code", "", csrf, url.Values{"identifier": {address}, "code": {"00000000"}}))
		}
		if all[0].status != http.StatusOK || all[1].status != http.StatusUnprocessableEntity || all[5].status != http.StatusUnprocessableEntity || all[6].status != http.StatusTooManyRequests {
			t.Errorf("%s: statuses %d %d %d %d", address, all[0].status, all[1].status, all[5].status, all[6].status)
		}
		var seen strings.Builder
		for _, r := range all {
			seen.WriteString(strings.NewReplacer(address, "X", csrf, "C").Replace(r.body))
		}
		pages = append(pages, seen.String())
	}
	for i, p := range pages[1:] {
		if p != pages[0] {
			t.Errorf("page %d differs from the known address's", i+1)
		}
	}
	if mails := e.sentEmails(); len(mails) != 1 || !strings.HasPrefix(mails[0], userEmail) {
		t.Errorf("mails: %q", mails)
	}
}

func TestMFAAfterReset(t *testing.T) {
	se := newStepUpEnv(t)
	enrollment, err := se.mfa.BeginTOTP(context.Background(), se.acct.ID, userEmail, "")
	if err != nil {
		t.Fatal(err)
	}
	me := audit.Actor{Type: audit.ActorAccount, ID: &se.acct.ID}
	confirmed, err := se.mfa.ConfirmTOTP(context.Background(), se.acct.ID, enrollment.ID, totpAt(t, enrollment.Secret, 0), me)
	if err != nil {
		t.Fatal(err)
	}
	b := se.browser(t)
	if _, loc := se.enter(t, b, "login", nil); !isCallback(loc) {
		t.Fatalf("Login asks for no MFA normally: %s", loc)
	}
	if r := b.reset(t, "", newPassword); r.status != http.StatusOK || !strings.Contains(r.body, "Go back to the application") {
		t.Fatalf("reset = %d\n%s", r.status, r.body)
	}
	signIn := func(b *browser) (string, string) {
		id := b.start(t, url.Values{"tenant": {"login"}})
		return id, b.submitPassword(t, id, b.toPassword(t, id, userEmail), userEmail, newPassword).header.Get("Location")
	}
	// Every session is asked until one passes; a recovery code will do.
	if _, loc := signIn(se.browser(t)); !strings.Contains(loc, "/login/stepup") {
		t.Fatalf("after a reset: %s", loc)
	}
	id, loc := signIn(b)
	if !strings.Contains(loc, "/login/stepup") {
		t.Fatalf("after a reset, another browser: %s", loc)
	}
	_, csrf := b.stepPage(t, id)
	if r := b.post(t, "/login/stepup/recovery", id, csrf, url.Values{"recovery_code": {confirmed.RecoveryCodes[0]}}); r.status != http.StatusSeeOther {
		t.Fatalf("recovery code = %d", r.status)
	}
	if r := b.do(t, "GET", stepUpURL(id), nil, nil); !isCallback(r.header.Get("Location")) {
		t.Fatalf("after the factor: %d %s", r.status, r.header.Get("Location"))
	}
	if _, loc := signIn(se.browser(t)); !isCallback(loc) {
		t.Errorf("once passed, Login asks again: %s", loc)
	}
}

// TestResetByPhone: a verified phone gets the code, paid by a Tenant of the
// Account that sends there, unless it is the Account's SMS factor.
func TestResetByPhone(t *testing.T) {
	se := newStepUpEnv(t)
	se.addPhone(t, se.acct.ID, userPhone)
	se.setPolicy(t, se.beta.ID, `{"sms": {"daily_budget": 0}}`)
	b := se.browser(t)
	if r, _ := b.askReset(t, "", "0911 234 567"); r.status != http.StatusOK {
		t.Fatalf("send = %d", r.status)
	}
	se.resets.Wait()
	se.out.mu.Lock()
	n := len(se.out.sms)
	se.out.mu.Unlock()
	if n != 1 || !eightDigits.MatchString(se.out.sms[0].Text) {
		t.Fatalf("%d SMS: %+v", n, se.out.sms)
	}
	ctx := context.Background()
	var beta, total int
	_ = se.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE tenant_id = $1), count(*) FROM sms_usage`, se.beta.ID).Scan(&beta, &total)
	})
	if beta != 0 || total != 1 {
		t.Errorf("charged: beta %d of %d", beta, total)
	}

	other := "+251911234599"
	me := audit.Actor{Type: audit.ActorAccount, ID: &se.acct.ID}
	if err := se.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		ident, err := identity.AddVerified(ctx, tx, se.acct.ID, identity.KindPhone, other, me)
		if err != nil {
			return err
		}
		return se.mfa.EnableSMS(ctx, tx, se.acct.ID, ident.ID, me)
	}); err != nil {
		t.Fatal(err)
	}
	if r, _ := b.askReset(t, "", other); r.status != http.StatusOK {
		t.Fatalf("send to the factor's phone = %d", r.status)
	}
	se.resets.Wait()
	if len(se.out.sms) != 1 {
		t.Error("the SMS factor's phone got a reset code")
	}
}

func TestResetLimits(t *testing.T) {
	hour := func(n int) ratelimit.Rule { return ratelimit.Rule{Limit: n, Window: time.Hour} }
	e := newEnv(t, fastArgon2, envLimits{reset: resetLimits{PerIdentifier: hour(1), PerIP: hour(3)}})
	_ = e.rdb.Del(context.Background(), redis.RateLimitKey(redis.RateLimitIP, "reset", "127.0.0.1")).Err()
	b := e.browser(t)
	for i, tc := range []struct {
		address string
		want    int
	}{
		{userEmail, http.StatusOK}, {userEmail, http.StatusTooManyRequests},
		{"nobody@example.com", http.StatusOK}, {"nobody@example.com", http.StatusTooManyRequests},
		{"third@example.com", http.StatusOK}, {"fourth@example.com", http.StatusTooManyRequests}, // the IP
	} {
		if r, _ := b.askReset(t, "", tc.address); r.status != tc.want {
			t.Errorf("%d %s = %d, want %d", i, tc.address, r.status, tc.want)
		}
	}
}

// TestSecurityNotices: the worker mails a password reset and a Platform
// Admin's MFA reset, with the reason, to the Account.
func TestSecurityNotices(t *testing.T) {
	e := newEnv(t, fastArgon2)
	ctx := context.Background()
	b := e.browser(t)
	b.reset(t, "", newPassword)
	admin := uuid.New()
	if err := e.mfa.Reset(ctx, e.acct.ID, uuid.Nil, audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin}); err == nil {
		t.Error("an admin MFA reset without a reason")
	}
	if err := e.mfa.Reset(ctx, e.acct.ID, uuid.Nil, audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin, Reason: "Lost phone, ticket 42"}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Pool.InTenantTx(ctx, e.tenantID, func(tx pgx.Tx) error {
		return session.PublishNotice(ctx, tx, &e.tenantID, e.acct.ID, session.NoticeMembershipSuspended, "Left", nil)
	}); err != nil {
		t.Fatal(err)
	}
	d := events.NewDispatcher(e.d.Pool)
	d.Handle(session.EventSecurityNotice, notice.New(e.contact).Handle)
	if _, err := d.DispatchOnce(ctx); err != nil {
		t.Fatal(err)
	}
	mails := e.sentEmails()[1:]
	if len(mails) != 3 {
		t.Fatalf("notices: %q", mails)
	}
	for i, want := range [][]string{
		{"Your password was changed"}, {"two-step verification was reset", "Reason given: Lost phone, ticket 42"},
		{"Your access to Login was suspended", "Reason given: Left"},
	} {
		for _, w := range want {
			if !strings.HasPrefix(mails[i], userEmail+"\n") || !strings.Contains(mails[i], w) {
				t.Errorf("notice %d lacks %q: %s", i, w, mails[i])
			}
		}
	}
}
