package web_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 test helper, as authenticator apps compute it
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/token"
)

// totpAt is what an authenticator app shows for a base32 secret, steps
// after now (RFC 6238: HMAC-SHA1, 6 digits, 30 s).
func totpAt(t *testing.T, secret string, steps int64) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(time.Now().Unix()/30+steps)) // #nosec G115 -- test clock
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

var (
	secretRe       = regexp.MustCompile(`<code class="secret">([A-Z2-7]+)</code>`)
	enrollmentRe   = regexp.MustCompile(`name="enrollment" value="([^"]+)"`)
	codeItemRe     = regexp.MustCompile(`<li><code>([A-Z0-9-]+)</code></li>`)
	sessionFieldRe = regexp.MustCompile(`name="session" value="([^"]+)"`)
)

func match(t *testing.T, re *regexp.Regexp, body string) string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("%s not found in page:\n%s", re, body)
	}
	return m[1]
}

// stepUpEnv is the F2 world: the Account is a Member of Beta, whose Policy
// requires MFA and 12-character passwords, and of Login, which has no
// rules (the chooser env's Platform Client is enabled in both).
type stepUpEnv struct{ chooserEnv }

func newStepUpEnv(t *testing.T) stepUpEnv {
	t.Helper()
	se := stepUpEnv{newChooserEnv(t)}
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "any"}, "password": {"min_length": 12}}`)
	return se
}

func (se stepUpEnv) setPolicy(t *testing.T, tenantID uuid.UUID, doc string) {
	t.Helper()
	p, err := policy.Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := se.d.Pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := policy.SetTenant(ctx, tx, audit.Actor{Type: audit.ActorSystem}, tenantID, p)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// enter signs in to the Client in a Tenant: with the password if the
// browser has no IAM Session, else by reusing it. It returns where the
// browser is sent next.
func (se stepUpEnv) enter(t *testing.T, b *browser, tenant string, extra url.Values) (string, string) {
	t.Helper()
	q := url.Values{"tenant": {tenant}}
	for k, v := range extra {
		q[k] = v
	}
	id := b.start(t, q)
	page := b.do(t, "GET", "/login?authRequest="+url.QueryEscape(id), nil, nil)
	if page.status == http.StatusOK {
		page = b.submitPassword(t, id, b.do(t, "POST", "/login/identifier",
			url.Values{"authRequest": {id}, "csrf": {csrfOf(t, page.body)}, "identifier": {userEmail}}, nil), userEmail, userPassword)
	}
	if page.status != http.StatusSeeOther {
		t.Fatalf("sign in to %s = %d:\n%s", tenant, page.status, page.body)
	}
	return id, page.header.Get("Location")
}

func isCallback(loc string) bool { return strings.Contains(loc, "/oauth/authorize/callback") }

func stepUpURL(id string) string { return "/login/stepup?authRequest=" + url.QueryEscape(id) }

// claimsAt exchanges the callback's code and returns the access token's
// claims.
func (se stepUpEnv) claimsAt(t *testing.T, b *browser, callback string) map[string]any {
	t.Helper()
	cb := b.do(t, "GET", callback, nil, nil)
	loc, _ := url.Parse(cb.header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code: %d %s", cb.status, cb.header.Get("Location"))
	}
	tr := b.exchange(t, code)
	if tr.status != http.StatusOK {
		t.Fatalf("token = %d %s", tr.status, tr.Error)
	}
	_, at := se.verify(t, tr.AccessToken)
	_, id := se.verify(t, tr.IDToken)
	if at["acr"] != id["acr"] {
		t.Fatalf("access and ID token acr differ: %v %v", at["acr"], id["acr"])
	}
	return at
}

func (b *browser) post(t *testing.T, path, id, csrf string, form url.Values) response {
	t.Helper()
	form.Set("authRequest", id)
	form.Set("csrf", csrf)
	return b.do(t, "POST", path, form, nil)
}

// TestStepUpF2 is docs/04 F2: Alice is prompted only when entering the
// stricter Tenant; after the Step-up, entering the other needs nothing.
func TestStepUpF2(t *testing.T) {
	se := newStepUpEnv(t)
	b := se.browser(t)

	// Tenant Login has no rules: straight to the code, single factor.
	_, loc := se.enter(t, b, "login", nil)
	if !isCallback(loc) {
		t.Fatalf("entering Login: %s, want the callback", loc)
	}
	if at := se.claimsAt(t, b, loc); at["acr"] != token.ACRPassword {
		t.Fatalf("acr in Login = %v", at["acr"])
	}

	// Beta requires MFA and Alice has none: forced TOTP enrollment.
	id, loc := se.enter(t, b, "beta", nil)
	if !strings.HasSuffix(loc, stepUpURL(id)) {
		t.Fatalf("entering Beta: %s, want the Step-up page", loc)
	}
	// No code can be had before the Step-up.
	if cb := b.do(t, "GET", "/oauth/authorize/callback?id="+url.QueryEscape(id), nil, nil); strings.Contains(cb.header.Get("Location"), "code=") {
		t.Fatal("the callback issued a code before the Step-up")
	}
	page := b.do(t, "GET", stepUpURL(id), nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, `<svg class="qr"`) {
		t.Fatalf("enrollment page = %d:\n%s", page.status, page.body)
	}
	secret, enrollment := match(t, secretRe, page.body), match(t, enrollmentRe, page.body)
	csrf := csrfOf(t, page.body)

	// The wrong code shows the same enrollment again.
	r := b.post(t, "/login/stepup/enroll", id, csrf, url.Values{"enrollment": {enrollment}, "code": {"000000"}})
	if r.status != http.StatusUnprocessableEntity || match(t, secretRe, r.body) != secret {
		t.Fatalf("wrong enrollment code = %d", r.status)
	}
	// The right one confirms it and shows the recovery codes once.
	r = b.post(t, "/login/stepup/enroll", id, csrf, url.Values{"enrollment": {enrollment}, "code": {totpAt(t, secret, 0)}})
	codes := codeItemRe.FindAllStringSubmatch(r.body, -1)
	if r.status != http.StatusOK || len(codes) != 10 {
		t.Fatalf("after enrollment = %d with %d recovery codes:\n%s", r.status, len(codes), r.body)
	}
	next := b.do(t, "GET", stepUpURL(id), nil, nil)
	if next.status != http.StatusSeeOther || !isCallback(next.header.Get("Location")) {
		t.Fatalf("after the Step-up = %d %s", next.status, next.header.Get("Location"))
	}
	at := se.claimsAt(t, b, next.header.Get("Location"))
	if at["acr"] != token.ACRMFA || !slices.Contains(toStrings(at["amr"]), token.AMRTOTP) {
		t.Fatalf("tokens after the Step-up: acr %v amr %v", at["acr"], at["amr"])
	}

	// Back to Login: nothing more, and the session's MFA shows in the token.
	_, loc = se.enter(t, b, "login", nil)
	if !isCallback(loc) {
		t.Fatalf("entering Login after the Step-up: %s", loc)
	}
	if at := se.claimsAt(t, b, loc); at["acr"] != token.ACRMFA {
		t.Fatalf("acr in Login after the Step-up = %v", at["acr"])
	}
	// And Beta again: satisfied by the same session.
	if _, loc = se.enter(t, b, "beta", nil); !isCallback(loc) {
		t.Fatalf("entering Beta again: %s", loc)
	}

	// A new browser: Alice has TOTP now, so Beta prompts for it. The code
	// used at enrollment is spent; the next step's code works once.
	b2 := se.browser(t)
	id, loc = se.enter(t, b2, "beta", nil)
	page = b2.do(t, "GET", stepUpURL(id), nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, `action="/login/stepup/totp"`) {
		t.Fatalf("MFA prompt = %d (from %s):\n%s", page.status, loc, page.body)
	}
	csrf = csrfOf(t, page.body)
	// The enrollment form cannot be replayed to add a factor without one.
	if r := b2.post(t, "/login/stepup/enroll", id, csrf, url.Values{"enrollment": {enrollment}, "code": {totpAt(t, secret, 1)}}); r.status != http.StatusSeeOther || r.header.Get("Location") == "" || isCallback(r.header.Get("Location")) {
		t.Fatalf("enroll form while a prompt is due = %d %s", r.status, r.header.Get("Location"))
	}
	if r := b2.post(t, "/login/stepup/totp", id, csrf, url.Values{"code": {totpAt(t, secret, 0)}}); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("reused code = %d", r.status)
	}
	r = b2.post(t, "/login/stepup/totp", id, csrf, url.Values{"code": {totpAt(t, secret, 1)}})
	if r.status != http.StatusSeeOther || !strings.HasSuffix(r.header.Get("Location"), stepUpURL(id)) {
		t.Fatalf("TOTP prompt = %d %s", r.status, r.header.Get("Location"))
	}
	if next := b2.do(t, "GET", stepUpURL(id), nil, nil); !isCallback(next.header.Get("Location")) {
		t.Fatalf("after TOTP = %d %s", next.status, next.header.Get("Location"))
	}

	// A third browser uses a recovery code instead.
	b3 := se.browser(t)
	id, _ = se.enter(t, b3, "beta", nil)
	page = b3.do(t, "GET", stepUpURL(id), nil, nil)
	r = b3.post(t, "/login/stepup/recovery", id, csrfOf(t, page.body), url.Values{"recovery_code": {codes[0][1]}})
	next = b3.do(t, "GET", stepUpURL(id), nil, nil)
	if r.status != http.StatusSeeOther || !isCallback(next.header.Get("Location")) {
		t.Fatalf("recovery code = %d, then %d %s", r.status, next.status, next.header.Get("Location"))
	}
	if at := se.claimsAt(t, b3, next.header.Get("Location")); !slices.Contains(toStrings(at["amr"]), token.AMRRecoveryCode) || at["acr"] != token.ACRMFA {
		t.Fatalf("recovery code tokens: acr %v amr %v", at["acr"], at["amr"])
	}
}

// TestStepUpPromptNoneAndACRValues: prompt=none cannot run a Step-up
// (interaction_required), and acr_values asks for MFA where the Policy
// does not.
func TestStepUpPromptNoneAndACRValues(t *testing.T) {
	se := newStepUpEnv(t)
	b := se.browser(t)
	if _, loc := se.enter(t, b, "login", nil); !isCallback(loc) {
		t.Fatalf("entering Login: %s", loc)
	}
	_, loc := se.enter(t, b, "beta", url.Values{"prompt": {"none"}})
	if !strings.HasPrefix(loc, redirectURI) || !strings.Contains(loc, "error=interaction_required") {
		t.Fatalf("prompt=none into Beta: %s", loc)
	}
	id, loc := se.enter(t, b, "login", url.Values{"acr_values": {token.ACRMFA}})
	if !strings.HasSuffix(loc, stepUpURL(id)) {
		t.Fatalf("acr_values=mfa in Login: %s, want the Step-up page", loc)
	}
}

// TestStepUpPhishingResistant: only a passkey satisfies it, and passkeys
// are not available yet, so the login is refused (access_denied).
func TestStepUpPhishingResistant(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "phishing_resistant", "allowed_factors": ["passkey"]}}`)
	b := se.browser(t)
	_, loc := se.enter(t, b, "beta", nil)
	if !strings.HasPrefix(loc, redirectURI) || !strings.Contains(loc, "error=access_denied") {
		t.Fatalf("phishing_resistant without a passkey: %s", loc)
	}
}

// TestStepUpPasswordAndReauth covers rule 6 (a password shorter than the
// Policy's minimum must change) and rule 1 (an old authentication must be
// repeated).
func TestStepUpPasswordAndReauth(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.login.ID, `{"password": {"min_length": 20}, "reauth": {"max_age": "15m"}}`)
	b := se.browser(t)

	id, loc := se.enter(t, b, "login", nil)
	page := b.do(t, "GET", stepUpURL(id), nil, nil)
	if !strings.HasSuffix(loc, stepUpURL(id)) || !strings.Contains(page.body, `action="/login/stepup/new-password"`) || !strings.Contains(page.body, "20") {
		t.Fatalf("change password page = %d (from %s):\n%s", page.status, loc, page.body)
	}
	csrf := csrfOf(t, page.body)
	newPassword := "a new and longer passphrase"
	change := func(current, next, confirm string) response {
		return b.post(t, "/login/stepup/new-password", id, csrf, url.Values{"current_password": {current}, "new_password": {next}, "confirm_password": {confirm}})
	}
	if r := change(userPassword, newPassword, "different"); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched passwords = %d", r.status)
	}
	if r := change(userPassword, "short one here", "short one here"); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("too short = %d", r.status)
	}
	// A cookie alone cannot change the password.
	if r := change("not my password", newPassword, newPassword); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("wrong current password = %d", r.status)
	}
	r := change(userPassword, newPassword, newPassword)
	if next := b.do(t, "GET", stepUpURL(id), nil, nil); r.status != http.StatusSeeOther || !isCallback(next.header.Get("Location")) {
		t.Fatalf("after the new password = %d, then %s", r.status, next.header.Get("Location"))
	}

	// The session's authentication is now older than reauth.max_age.
	ctx := context.Background()
	if err := se.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE iam_sessions SET auth_time = now() - interval '1 hour' WHERE account_id = $1`, se.acct.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id, loc = se.enter(t, b, "login", nil)
	page = b.do(t, "GET", stepUpURL(id), nil, nil)
	if !strings.HasSuffix(loc, stepUpURL(id)) || !strings.Contains(page.body, `action="/login/stepup/password"`) {
		t.Fatalf("re-authentication page = %d (from %s):\n%s", page.status, loc, page.body)
	}
	csrf = csrfOf(t, page.body)
	if r := b.post(t, "/login/stepup/password", id, csrf, url.Values{"password": {userPassword}}); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("old password = %d", r.status)
	}
	r = b.post(t, "/login/stepup/password", id, csrf, url.Values{"password": {newPassword}})
	next := b.do(t, "GET", stepUpURL(id), nil, nil)
	if r.status != http.StatusSeeOther || !isCallback(next.header.Get("Location")) {
		t.Fatalf("after re-authenticating = %d, then %d %s", r.status, next.status, next.header.Get("Location"))
	}
	if at := se.claimsAt(t, b, next.header.Get("Location")); time.Since(time.Unix(int64(at["auth_time"].(float64)), 0)) > time.Minute {
		t.Fatalf("auth_time after re-authenticating = %v", at["auth_time"])
	}
}

// TestStepUpPromptLogin: prompt=login (max_age=0) asks for the password at
// the sign-in page; the fresh login meets it, so there is no Step-up loop.
// A short reauth.max_age is met the same way by a login in this request.
func TestStepUpPromptLogin(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.login.ID, `{"reauth": {"max_age": "1m"}}`)
	b := se.browser(t)
	if _, loc := se.enter(t, b, "login", nil); !isCallback(loc) {
		t.Fatalf("first login: %s", loc)
	}
	for _, extra := range []url.Values{{"prompt": {"login"}}, {"max_age": {"0"}}} {
		id := b.start(t, url.Values{"tenant": {"login"}, "prompt": extra["prompt"], "max_age": extra["max_age"]})
		page := b.do(t, "GET", "/login?authRequest="+url.QueryEscape(id), nil, nil)
		if page.status != http.StatusOK {
			t.Fatalf("%v: sign-in page = %d, want the identifier form", extra, page.status)
		}
		pw := b.do(t, "POST", "/login/identifier", url.Values{"authRequest": {id}, "csrf": {csrfOf(t, page.body)}, "identifier": {userEmail}}, nil)
		if done := b.submitPassword(t, id, pw, userEmail, userPassword); !isCallback(done.header.Get("Location")) {
			t.Fatalf("%v: after the password = %d %s, want the callback", extra, done.status, done.header.Get("Location"))
		}
	}
}

// TestReauthKeepsFactors: re-authenticating for one Tenant moves auth_time
// but keeps the session's second factor, so another Tenant's tokens keep
// their level.
func TestReauthKeepsFactors(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.login.ID, `{"reauth": {"max_age": "15m"}}`)
	b := se.browser(t)
	id, _ := se.enter(t, b, "beta", nil)
	page := b.do(t, "GET", stepUpURL(id), nil, nil)
	secret, enrollment := match(t, secretRe, page.body), match(t, enrollmentRe, page.body)
	b.post(t, "/login/stepup/enroll", id, csrfOf(t, page.body), url.Values{"enrollment": {enrollment}, "code": {totpAt(t, secret, 0)}})
	if next := b.do(t, "GET", stepUpURL(id), nil, nil); !isCallback(next.header.Get("Location")) {
		t.Fatalf("after enrollment: %s", next.header.Get("Location"))
	}
	ctx := context.Background()
	if err := se.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE iam_sessions SET auth_time = now() - interval '1 hour' WHERE account_id = $1`, se.acct.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id, _ = se.enter(t, b, "login", nil)
	page = b.do(t, "GET", stepUpURL(id), nil, nil)
	b.post(t, "/login/stepup/password", id, csrfOf(t, page.body), url.Values{"password": {userPassword}})
	next := b.do(t, "GET", stepUpURL(id), nil, nil)
	if !isCallback(next.header.Get("Location")) {
		t.Fatalf("after re-authenticating: %s", next.header.Get("Location"))
	}
	if at := se.claimsAt(t, b, next.header.Get("Location")); at["acr"] != token.ACRMFA || !slices.Contains(toStrings(at["amr"]), token.AMRTOTP) {
		t.Fatalf("after re-authenticating: acr %v amr %v, want the factor kept", at["acr"], at["amr"])
	}
	// Beta still needs nothing.
	if _, loc := se.enter(t, b, "beta", nil); !isCallback(loc) {
		t.Fatalf("Beta after the re-authentication: %s", loc)
	}
}
