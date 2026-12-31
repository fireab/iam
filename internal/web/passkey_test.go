package web_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa/passkeytest"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// rpID stands for the IAM's host. The browser scopes a passkey to it; the
// test server is reached by IP address, which cannot be one.
const rpID = "iam.example.com"

// passkeyOptions asks an options path for a ceremony, as passkey.js does.
func (b *browser) passkeyOptions(t *testing.T, path, id, csrf string) (string, any) {
	t.Helper()
	r := b.post(t, path, id, csrf, url.Values{})
	var o struct {
		Ceremony  string         `json:"ceremony"`
		PublicKey map[string]any `json:"publicKey"`
	}
	if r.status != http.StatusOK || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s = %d\n%s", path, r.status, r.body)
	}
	if err := json.Unmarshal([]byte(r.body), &o); err != nil {
		t.Fatal(err)
	}
	return o.Ceremony, o.PublicKey
}

func (b *browser) enrollPasskey(t *testing.T, id, csrf string, key *passkeytest.Authenticator) response {
	t.Helper()
	ceremony, o := b.passkeyOptions(t, "/login/stepup/passkey/options", id, csrf)
	return b.post(t, "/login/stepup/passkey/enroll", id, csrf, url.Values{"ceremony": {ceremony}, "credential": {string(key.Create(t, o))}})
}

func (b *browser) usePasskey(t *testing.T, id, csrf string, key *passkeytest.Authenticator) response {
	t.Helper()
	ceremony, o := b.passkeyOptions(t, "/login/stepup/passkey/options", id, csrf)
	return b.post(t, "/login/stepup/passkey", id, csrf, url.Values{"ceremony": {ceremony}, "credential": {string(key.Get(t, o))}})
}

// passkeyLogin starts a login to a Tenant and signs in with the passkey.
func (b *browser) passkeyLogin(t *testing.T, tenant string, key *passkeytest.Authenticator) (string, response) {
	t.Helper()
	id := b.start(t, url.Values{"tenant": {tenant}})
	page := b.do(t, "GET", "/login?authRequest="+url.QueryEscape(id), nil, nil)
	csrf := csrfOf(t, page.body)
	ceremony, o := b.passkeyOptions(t, "/login/passkey/options", id, csrf)
	return id, b.post(t, "/login/passkey", id, csrf, url.Values{"ceremony": {ceremony}, "credential": {string(key.Get(t, o))}})
}

const needsPasskey = `{"mfa": {"required": "phishing_resistant"}, "password": {"min_length": 12}}`

// TestPasskeyEnrollThenLogin: a Tenant that needs a phishing-resistant
// factor has one enrolled, and then the passkey alone signs in, with acr
// phr.
func TestPasskeyEnrollThenLogin(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, needsPasskey)
	key := passkeytest.New(se.srv.URL, rpID)
	b := se.browser(t)

	id, loc := se.enter(t, b, "beta", nil)
	page, csrf := b.stepPage(t, id)
	if !strings.HasSuffix(loc, stepUpURL(id)) || !strings.Contains(page.body, `action="/login/stepup/passkey/enroll"`) || strings.Contains(page.body, "<svg") {
		t.Fatalf("enrollment page (from %s):\n%s", loc, page.body)
	}
	// Made on a look-alike site: refused, and the page is shown again.
	phished := passkeytest.New("https://evil.example.com", rpID)
	if r := b.enrollPasskey(t, id, csrf, phished); r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "That passkey was not accepted") {
		t.Fatalf("wrong origin = %d\n%s", r.status, r.body)
	}
	// The other form does not skip the enrollment.
	if r := b.post(t, "/login/stepup/passkey", id, csrf, url.Values{}); r.status != http.StatusSeeOther || isCallback(r.header.Get("Location")) {
		t.Fatalf("use form while an enrollment is due = %d %s", r.status, r.header.Get("Location"))
	}
	if r := b.enrollPasskey(t, id, csrf, key); r.status != http.StatusSeeOther {
		t.Fatalf("enroll = %d\n%s", r.status, r.body)
	}
	loc = b.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location")
	if !isCallback(loc) {
		t.Fatalf("after the enrollment: %s", loc)
	}
	at := se.claimsAt(t, b, loc)
	if amr := toStrings(at["amr"]); at["acr"] != token.ACRPhishingResistant || !slices.Equal(amr, []string{token.AMRPassword, token.AMRHardwareKey}) {
		t.Fatalf("password and passkey: acr %v amr %v", at["acr"], amr)
	}

	// Another browser: no Identifier, no password, no Step-up.
	b2 := se.browser(t)
	_, r := b2.passkeyLogin(t, "beta", key)
	if loc = r.header.Get("Location"); r.status != http.StatusSeeOther || !isCallback(loc) {
		t.Fatalf("passkey login = %d %s\n%s", r.status, loc, r.body)
	}
	at = se.claimsAt(t, b2, loc)
	if amr := toStrings(at["amr"]); at["acr"] != token.ACRPhishingResistant || !slices.Equal(amr, []string{token.AMRHardwareKey}) {
		t.Fatalf("passkey login: acr %v amr %v", at["acr"], amr)
	}

	// A password login elsewhere is asked for the passkey.
	b3 := se.browser(t)
	id, _ = se.enter(t, b3, "beta", nil)
	page, csrf = b3.stepPage(t, id)
	if !strings.Contains(page.body, `action="/login/stepup/passkey"`) {
		t.Fatalf("prompt:\n%s", page.body)
	}
	if r := b3.usePasskey(t, id, csrf, key); r.status != http.StatusSeeOther {
		t.Fatalf("passkey prompt = %d\n%s", r.status, r.body)
	}
	// Once done, the options tell the script where to go on.
	var next struct{ Next string }
	r = b3.post(t, "/login/stepup/passkey/options", id, csrf, url.Values{})
	if err := json.Unmarshal([]byte(r.body), &next); err != nil || r.status != http.StatusOK || !isCallback(next.Next) {
		t.Fatalf("options without a step = %d %s", r.status, r.body)
	}
	if at := se.claimsAt(t, b3, next.Next); at["acr"] != token.ACRPhishingResistant {
		t.Fatalf("after the passkey prompt: acr %v", at["acr"])
	}

	// A session too old for the Policy: the passkey does in place of the
	// password.
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "phishing_resistant"}, "reauth": {"max_age": "15m"}}`)
	if err := se.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE iam_sessions SET auth_time = now() - interval '1 hour' WHERE account_id = $1`, se.acct.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id, _ = se.enter(t, b2, "beta", nil)
	page, csrf = b2.stepPage(t, id)
	if !strings.Contains(page.body, `action="/login/stepup/password"`) || !strings.Contains(page.body, `action="/login/stepup/passkey"`) {
		t.Fatalf("re-authentication page:\n%s", page.body)
	}
	if r := b2.usePasskey(t, id, csrf, key); r.status != http.StatusSeeOther {
		t.Fatalf("re-authentication = %d\n%s", r.status, r.body)
	}
	loc = b2.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location")
	if !isCallback(loc) {
		t.Fatalf("after re-authentication: %s", loc)
	}
	if at := se.claimsAt(t, b2, loc); time.Since(time.Unix(int64(at["auth_time"].(float64)), 0)) > time.Minute {
		t.Errorf("auth_time after re-authentication = %v", at["auth_time"])
	}
}

// TestPasskeyLoginRefused: a login that fails says nothing about why, and
// is audited.
func TestPasskeyLoginRefused(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, needsPasskey)
	key := passkeytest.New(se.srv.URL, rpID)
	b := se.browser(t)
	id, _ := se.enter(t, b, "beta", nil)
	_, csrf := b.stepPage(t, id)
	if r := b.enrollPasskey(t, id, csrf, key); r.status != http.StatusSeeOther {
		t.Fatalf("enroll = %d", r.status)
	}

	refused := func(what string, key *passkeytest.Authenticator) {
		t.Helper()
		_, r := se.browser(t).passkeyLogin(t, "beta", key)
		if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "That passkey was not accepted") || r.header.Get("Location") != "" {
			t.Errorf("%s = %d\n%s", what, r.status, r.body)
		}
	}
	phished, unlocked := *key, *key
	phished.Origin, unlocked.NoUV = "https://evil.example.com", true
	refused("wrong origin", &phished)
	refused("no user verification", &unlocked)

	// The options and forms need the CSRF token.
	id = b.start(t, nil)
	for _, p := range []string{"/login/passkey/options", "/login/passkey", "/login/stepup/passkey/options", "/login/stepup/passkey", "/login/stepup/passkey/enroll"} {
		if r := b.post(t, p, id, "forged", url.Values{}); r.status != http.StatusForbidden {
			t.Errorf("%s with a forged token = %d", p, r.status)
		}
	}

	// An MFA reset removes the passkey.
	if err := se.mfa.Reset(t.Context(), se.acct.ID, uuid.Nil, audit.Actor{Type: audit.ActorSystem}); err != nil {
		t.Fatal(err)
	}
	refused("removed", key)
}

// TestPasskeyScript: the module is served, and pages load it only where a
// passkey can be used.
func TestPasskeyScript(t *testing.T) {
	e := newStepUpEnv(t)
	b := e.browser(t)
	if r := b.do(t, "GET", "/login/static/passkey.js", nil, nil); r.status != http.StatusOK || !strings.Contains(r.header.Get("Content-Type"), "javascript") {
		t.Errorf("passkey.js = %d %s", r.status, r.header.Get("Content-Type"))
	}
	id := b.start(t, nil)
	page := b.do(t, "GET", "/login?authRequest="+url.QueryEscape(id), nil, nil)
	if !strings.Contains(page.body, `src="/login/static/passkey.js"`) || !strings.Contains(page.body, "Sign in with a passkey") {
		t.Errorf("login page:\n%s", page.body)
	}
	if r := b.toPassword(t, id, userEmail); strings.Contains(r.body, "passkey") {
		t.Error("the password page loads the passkey script")
	}
}

// TestDisableDuringLogin: a login holds the Account's status until its IAM
// Session is there for DisableAccount to end, and a disabled Account gets
// none.
func TestDisableDuringLogin(t *testing.T) {
	e := newEnv(t, fastArgon2)
	ctx := t.Context()
	disable := func(tx pgx.Tx) error {
		_, err := identity.DisableAccount(ctx, tx, e.acct.ID, "", session.NewStore(e.d.Pool, e.rdb), audit.Actor{Type: audit.ActorSystem})
		return err
	}
	if err := e.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if err := identity.RecordLogin(ctx, tx, e.acct.ID); err != nil {
			return err
		}
		err := e.d.Pool.InAccountTx(ctx, func(other pgx.Tx) error {
			if _, err := other.Exec(ctx, `SET LOCAL lock_timeout = '200ms'`); err != nil {
				return err
			}
			return disable(other)
		})
		if err == nil || !strings.Contains(err.Error(), "lock timeout") {
			t.Errorf("disabled while a login holds the account: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Pool.InAccountTx(ctx, disable); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error { return identity.RecordLogin(ctx, tx, e.acct.ID) }); !errors.Is(err, identity.ErrNotActive) {
		t.Errorf("disabled account = %v", err)
	}
}
