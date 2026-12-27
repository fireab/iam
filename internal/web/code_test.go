package web_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/token"
)

// outbox records what the notification providers were given.
type outbox struct {
	mu    sync.Mutex
	sms   []notify.SMS
	email []notify.Email
}

func (o *outbox) SendSMS(_ context.Context, m notify.SMS) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sms = append(o.sms, m)
	return nil
}

func (o *outbox) SendEmail(_ context.Context, m notify.Email) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.email = append(o.email, m)
	return nil
}

const userPhone = "+251911234567"

var sixDigits = regexp.MustCompile(`\d{6}`)

// lastSMS returns the recipient and code of the n-th SMS sent, the last.
func (o *outbox) lastSMS(t *testing.T, n int) (string, string) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.sms) != n {
		t.Fatalf("%d SMS sent, want %d", len(o.sms), n)
	}
	m := o.sms[n-1]
	return m.To, sixDigits.FindString(m.Text)
}

// addPhone gives the Account a verified phone.
func (e *env) addPhone(t *testing.T, accountID uuid.UUID, phone string) {
	t.Helper()
	ctx := context.Background()
	if err := e.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := identity.AddVerified(ctx, tx, accountID, identity.KindPhone, phone, audit.Actor{Type: audit.ActorSystem})
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func wrongCode(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

// stepPage opens the Step-up page and returns it with its CSRF token.
func (b *browser) stepPage(t *testing.T, id string) (response, string) {
	t.Helper()
	page := b.do(t, "GET", stepUpURL(id), nil, nil)
	if page.status != http.StatusOK {
		t.Fatalf("step-up page = %d %s", page.status, page.header.Get("Location"))
	}
	return page, csrfOf(t, page.body)
}

// TestSMSFactor: a Tenant that allows SMS enrolls the phone as a factor,
// prompts with it at the next login, and the tokens say amr sms, acr mfa.
func TestSMSFactor(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "any", "allowed_factors": ["totp", "sms"]}}`)
	b := se.browser(t)
	id, _ := se.enter(t, b, "beta", nil)
	page, csrf := b.stepPage(t, id)
	if !strings.Contains(page.body, `<svg class="qr"`) || !strings.Contains(page.body, "/login/stepup/code/send") {
		t.Fatalf("both factors should be offered:\n%s", page.body)
	}

	// An invalid number, and one in a country the Tenant does not send to.
	for number, want := range map[string]string{"0111234567": "valid mobile", "+254712345678": "to that country"} {
		if r := b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {number}}); r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, want) {
			t.Errorf("%s = %d\n%s", number, r.status, r.body)
		}
	}
	se.out.lastSMSNone(t)

	r := b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {"0911 234 567"}})
	if r.status != http.StatusOK || !strings.Contains(r.body, "We sent a code to &#43;251911234567") {
		t.Fatalf("send = %d\n%s", r.status, r.body)
	}
	to, code := se.out.lastSMS(t, 1)
	if to != userPhone {
		t.Fatalf("sent to %s", to)
	}
	// Asking again at once is throttled; the first code still works.
	if r := b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {userPhone}}); r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "a moment ago") {
		t.Errorf("resend = %d", r.status)
	}
	se.out.lastSMS(t, 1)
	// A wrong code, then the right one for another number: refused.
	for _, form := range []url.Values{{"to": {userPhone}, "code": {wrongCode(code)}}, {"to": {"+251911234568"}, "code": {code}}} {
		if r := b.post(t, "/login/stepup/code/verify", id, csrf, form); r.status != http.StatusUnprocessableEntity {
			t.Errorf("%v = %d", form, r.status)
		}
	}
	r = b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"to": {userPhone}, "code": {code}})
	if r.status != http.StatusSeeOther {
		t.Fatalf("right code = %d\n%s", r.status, r.body)
	}
	at := se.claimsAt(t, b, b.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location"))
	if at["acr"] != token.ACRMFA || !slices.Contains(at["amr"].([]any), any(token.AMRSMS)) {
		t.Errorf("claims acr %v amr %v", at["acr"], at["amr"])
	}

	// A new browser is prompted; the code goes to the enrolled phone,
	// whatever the form says, and the page masks it.
	b = se.browser(t)
	id, _ = se.enter(t, b, "beta", nil)
	page, csrf = b.stepPage(t, id)
	if strings.Contains(page.body, "911234") || !strings.Contains(page.body, "•567") {
		t.Errorf("the phone is not masked:\n%s", page.body)
	}
	r = b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {"+251911999999"}})
	if r.status != http.StatusOK || strings.Contains(r.body, "911234") {
		t.Fatalf("send = %d", r.status)
	}
	to, code = se.out.lastSMS(t, 2)
	if to != userPhone {
		t.Fatalf("a password alone moved the code to %s", to)
	}
	if r := b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"code": {code[:3] + " " + code[3:]}}); r.status != http.StatusSeeOther {
		t.Fatalf("right code = %d\n%s", r.status, r.body)
	}
	if loc := b.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location"); !isCallback(loc) {
		t.Fatalf("after the code: %s", loc)
	}

	// SMS never meets phishing_resistant.
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "phishing_resistant", "allowed_factors": ["passkey", "sms"]}}`)
	id, _ = se.enter(t, b, "beta", nil)
	if page, _ := b.stepPage(t, id); !strings.Contains(page.body, `action="/login/stepup/passkey/enroll"`) || strings.Contains(page.body, "/login/stepup/code/") {
		t.Errorf("phishing_resistant with sms:\n%s", page.body)
	}
}

func (o *outbox) lastSMSNone(t *testing.T) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.sms) != 0 {
		t.Fatalf("%d SMS sent, want none", len(o.sms))
	}
}

// TestSixthCodeAttemptFails: five wrong codes lock it, also for the right one.
func TestSixthCodeAttemptFails(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "any", "allowed_factors": ["sms"]}}`)
	b := se.browser(t)
	id, _ := se.enter(t, b, "beta", nil)
	page, csrf := b.stepPage(t, id)
	if strings.Contains(page.body, "<svg") {
		t.Error("an authenticator app is offered although the Tenant allows only SMS")
	}
	b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {userPhone}})
	_, code := se.out.lastSMS(t, 1)
	for range 5 {
		b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"to": {userPhone}, "code": {wrongCode(code)}})
	}
	r := b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"to": {userPhone}, "code": {code}})
	if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "Too many wrong codes") {
		t.Fatalf("sixth attempt = %d\n%s", r.status, r.body)
	}
	if r := b.post(t, "/login/stepup/totp", id, csrf, url.Values{"code": {"123456"}}); r.status != http.StatusSeeOther {
		t.Errorf("a TOTP form where only SMS is offered = %d", r.status)
	}
}

// TestRequiredPhone is rule 4: the phone is added, verified by SMS and then
// signs in; userinfo has the phone claims. Rule 5: a Tenant that allows
// only phone sign-in asks an email session to prove it.
func TestRequiredPhone(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{"identifiers": {"required": ["phone"]}}`)
	b := se.browser(t)
	id, _ := se.enter(t, b, "beta", nil)
	page, csrf := b.stepPage(t, id)
	if !strings.Contains(page.body, "requires a confirmed phone number") {
		t.Fatalf("page:\n%s", page.body)
	}
	b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {"0911234567"}})
	_, code := se.out.lastSMS(t, 1)
	if r := b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"to": {userPhone}, "code": {code}}); r.status != http.StatusSeeOther {
		t.Fatalf("right code = %d\n%s", r.status, r.body)
	}
	if loc := b.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location"); !isCallback(loc) {
		t.Fatalf("after the code: %s", loc)
	}

	// Sign in with the phone, in its national form, where only a phone may.
	se.setPolicy(t, se.beta.ID, `{"identifiers": {"required": ["phone"], "allowed_for_login": ["phone"]}}`)
	b = se.browser(t)
	id = b.start(t, url.Values{"tenant": {"beta"}})
	pw := b.toPassword(t, id, "0911 23 45 67")
	if !strings.Contains(pw.body, "Signing in as &#43;251911234567") {
		t.Fatalf("password page:\n%s", pw.body)
	}
	r := b.submitPassword(t, id, pw, "0911234567", userPassword)
	if r.status != http.StatusSeeOther || !isCallback(r.header.Get("Location")) {
		t.Fatalf("phone sign-in = %d %s", r.status, r.header.Get("Location"))
	}

	// Signed in with the email there: the known phone is proved first.
	b = se.browser(t)
	id, _ = se.enter(t, b, "beta", nil)
	page, csrf = b.stepPage(t, id)
	if !strings.Contains(page.body, "sign in with a phone number") {
		t.Fatalf("page:\n%s", page.body)
	}
	b.post(t, "/login/stepup/code/send", id, csrf, url.Values{})
	_, code = se.out.lastSMS(t, 2)
	b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"code": {code}})
	if loc := b.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location"); !isCallback(loc) {
		t.Fatalf("after proving the phone: %s", loc)
	}
}

// TestPhoneOfAnotherAccount: only someone who receives the code learns that
// the number is taken; and an unverified phone does not sign in.
func TestPhoneOfAnotherAccount(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{"identifiers": {"required": ["phone"]}}`)
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}
	if err := se.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Phone: userPhone, Status: identity.StatusActive}, system)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	se.exec(t, `INSERT INTO account_identifiers (id, account_id, kind, value_norm) VALUES ($1, $2, 'phone', '+251911234500')`, uuid.New(), se.acct.ID)
	b := se.browser(t)
	id := b.start(t, nil)
	pw := b.toPassword(t, id, "+251911234500")
	if r := b.submitPassword(t, id, pw, "+251911234500", userPassword); r.status != http.StatusOK || !strings.Contains(r.body, "incorrect") {
		t.Errorf("unverified phone sign-in = %d", r.status)
	}

	id, _ = se.enter(t, b, "beta", nil)
	_, csrf := b.stepPage(t, id)
	r := b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {userPhone}})
	if r.status != http.StatusOK || strings.Contains(r.body, "Another account") {
		t.Fatalf("send = %d", r.status)
	}
	_, code := se.out.lastSMS(t, 1)
	r = b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"to": {userPhone}, "code": {code}})
	if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "Another account") {
		t.Fatalf("verify = %d\n%s", r.status, r.body)
	}
}

// TestSMSStepsThatCannotFinish are refused, not shown: no budget, or the
// Account's phone is in a country the Tenant does not send to.
func TestSMSStepsThatCannotFinish(t *testing.T) {
	se := newStepUpEnv(t)
	b := se.browser(t)
	se.setPolicy(t, se.beta.ID, `{"identifiers": {"required": ["phone"]}, "sms": {"daily_budget": 0}}`)
	if _, loc := se.enter(t, b, "beta", nil); !strings.Contains(loc, "error=access_denied") {
		t.Errorf("budget 0: %s", loc)
	}
	se.addPhone(t, se.acct.ID, userPhone)
	se.setPolicy(t, se.beta.ID, `{"identifiers": {"allowed_for_login": ["phone"]}, "sms": {"allowed_countries": ["KE"]}}`)
	if _, loc := se.enter(t, b, "beta", nil); !strings.Contains(loc, "error=access_denied") {
		t.Errorf("another country: %s", loc)
	}
}

// TestLostPhoneAfterReset: after an MFA reset the lost phone no longer
// takes the codes: a new one is confirmed and becomes the primary.
func TestLostPhoneAfterReset(t *testing.T) {
	se := newStepUpEnv(t)
	se.addPhone(t, se.acct.ID, "+251911234500")
	admin := uuid.New()
	if err := se.mfa.Reset(context.Background(), se.acct.ID, uuid.Nil, audit.Actor{Type: audit.ActorAccount, ID: &admin, Reason: "lost phone"}); err != nil {
		t.Fatal(err)
	}
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "any", "allowed_factors": ["sms"]}}`)
	b := se.browser(t)
	id, _ := se.enter(t, b, "beta", nil)
	_, csrf := b.stepPage(t, id)
	b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {userPhone}})
	to, code := se.out.lastSMS(t, 1)
	if to != userPhone {
		t.Fatalf("sent to %s", to)
	}
	if r := b.post(t, "/login/stepup/code/verify", id, csrf, url.Values{"to": {userPhone}, "code": {code}}); r.status != http.StatusSeeOther {
		t.Fatalf("right code = %d", r.status)
	}
	var primary string
	if err := se.d.Pool.InAccountTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT value_norm FROM account_identifiers WHERE account_id = $1 AND kind = 'phone' AND is_primary`, se.acct.ID).Scan(&primary)
	}); err != nil || primary != userPhone {
		t.Errorf("primary phone = %s, %v", primary, err)
	}
}

// TestCodeInAmharic: the page and the message follow the browser's language.
func TestCodeInAmharic(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{"identifiers": {"required": ["phone"]}}`)
	b := se.browser(t)
	id, _ := se.enter(t, b, "beta", url.Values{"ui_locales": {"am"}})
	page, csrf := b.stepPage(t, id)
	if !strings.Contains(page.body, "ስልክ ቁጥርዎን ያረጋግጡ") {
		t.Errorf("page:\n%s", page.body)
	}
	b.post(t, "/login/stepup/code/send", id, csrf, url.Values{"to": {userPhone}})
	if len(se.out.sms) != 1 || !strings.Contains(se.out.sms[0].Text, "የማረጋገጫ ኮድዎ") {
		t.Errorf("sms: %+v", se.out.sms)
	}
}
