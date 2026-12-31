package web_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/config"
	iamcrypto "github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/telemetry"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/recovery"
	"github.com/fireab/iam/internal/server"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
	"github.com/fireab/iam/internal/web"
)

const (
	userEmail     = "ana@example.com"
	userPassword  = "tef bunna arat kilo"
	clientID      = "login-test-spa"
	redirectURI   = "http://localhost:3000/callback"
	postLogoutURI = "http://localhost:3000/signed-out"
)

type env struct {
	passwords *identity.Passwords
	resets    *recovery.Service
	contact   *contact.Service
	mfa       *mfa.Service
	out       *outbox // what the notification providers were given
	signer    token.Signer
	clientID  string // unique: test databases share one Redis client cache
	srv       *httptest.Server
	d         *dbtest.DB
	rdb       *redis.Client
	acct      identity.Account
	tenantID  uuid.UUID // the Client's owner Tenant
	provider  *oidcprovider.Provider
	keyring   *iamcrypto.Keyring
	login     *web.Login
	accounts  *account.Service
	admins    *platformadmin.Service
	passkeys  *mfa.Passkeys
	rotating  *token.RotatingSigner // signer
}

// newEnv runs the whole public handler (provider + login UI) over TLS, so
// Secure __Host- cookies work, on real PostgreSQL and Redis, with one
// public Client and one active Account with a password.
// envLimits turns rate limiting on in a test environment.
type envLimits struct {
	limiter  *ratelimit.Limiter // nil: built on the test Redis
	provider oidcprovider.RateLimits
	login    web.LoginLimits
	reset    resetLimits
}

type resetLimits = recovery.Limits

func newEnv(t *testing.T, params identity.Argon2Params, limits ...envLimits) *env {
	t.Helper()
	url := testenv.Get(t, "IAM_TEST_REDIS_URL")
	rdb, err := redis.Open(config.Secret(url))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	d := dbtest.New(t)
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}

	cid := clientID + "-" + uuid.NewString()[:8]
	var acc identity.Account
	var tenantID uuid.UUID
	err = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ten, err := tenancy.CreateTenant(ctx, tx, "login", "Login", system)
		if err != nil {
			return err
		}
		tenantID = ten.ID
		if _, _, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: cid, Name: "SPA", Type: clients.TypePublic,
			AuthMethod: clients.AuthNone, OwnerTenantID: &ten.ID, Development: true, FirstParty: true,
			RedirectURIs: []string{redirectURI}, AllowedScopes: []string{"openid", "email", "offline_access"},
			PostLogoutRedirectURIs: []string{postLogoutURI},
		}, system); err != nil {
			return err
		}
		var ident identity.Identifier
		acc, ident, err = identity.CreateAccount(ctx, tx, identity.NewAccount{Email: userEmail, Status: identity.StatusActive}, system)
		if err != nil {
			return err
		}
		if _, err = identity.MarkVerified(ctx, tx, ident.ID, system); err != nil {
			return err
		}
		return addMember(ctx, tx, ten.ID, acc.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := identity.NewHasher(params, identity.DefaultPool)
	if err != nil {
		t.Fatal(err)
	}
	passwords := identity.NewPasswords(d.Pool, hasher, identity.NewBreachCheck(nil), nil) // seeding: no sessions yet
	if err := passwords.Set(ctx, acc.ID, userPassword, 8, system); err != nil {
		t.Fatal(err)
	}

	line, _ := iamcrypto.GenerateKeyLine(1)
	keyring, _ := iamcrypto.ParseKeyring([]byte(line))
	keys := token.NewKeyStore(d.Pool, keyring)
	if _, err := keys.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := keys.EnsureNextKey(ctx); err != nil {
		t.Fatal(err)
	}
	signer, err := token.NewRotatingSigner(ctx, keys)
	if err != nil {
		t.Fatal(err)
	}

	var handler http.Handler
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	registry := clients.NewRegistry(d.Pool, rdb)
	auth, _ := clients.NewAuthenticator(registry, d.Pool, srv.URL+oidcprovider.TokenPath, srv.URL)
	pc := oidcprovider.ProviderConfig{Issuer: srv.URL}
	var lim *envLimits
	if len(limits) > 0 {
		lim = &limits[0]
		if lim.limiter == nil {
			lim.limiter = ratelimit.New(rdb)
		}
		// All tests share one Redis and the address 127.0.0.1: start clean.
		for _, k := range []string{"login", "token", "authorize", "revoke", "introspect"} {
			_ = rdb.Del(context.Background(), redis.RateLimitKey(redis.RateLimitIP, k, "127.0.0.1")).Err()
		}
		lim.provider.Limiter = lim.limiter
		pc.RateLimits = lim.provider
		lim.login.Limiter = lim.limiter
		lim.login.Subjects, _ = keyring.DeriveKey(iamcrypto.PurposeRateLimitIdentifier)
	}
	codeKey, _ := keyring.DeriveKey(iamcrypto.PurposeOIDCCode)
	copy(pc.CryptoKey[:], codeKey)
	sessions := session.NewStore(d.Pool, rdb)
	otps, err := identity.NewOTPs(rdb, keyring)
	if err != nil {
		t.Fatal(err)
	}
	out := &outbox{}
	factors := mfa.NewService(d.Pool, keyring, nil, "Central IAM", sessions)
	codes := contact.New(d.Pool, otps, notify.Notifier{Email: out, SMS: out}, nil, contact.Limits{})
	provider, err := oidcprovider.NewProvider(pc, oidcprovider.NewStorage(oidcprovider.StorageDeps{
		Pool: d.Pool, Redis: rdb, Registry: registry, Auth: auth, Signer: signer, Sessions: sessions,
		JWKS: token.NewJWKSCache(keys, nil), Sends: codes.Sends,
	}))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, _ := keyring.DeriveKey(iamcrypto.PurposeLoginCSRF)
	passwords = identity.NewPasswords(d.Pool, hasher, identity.NewBreachCheck(nil), sessions)
	deps := recovery.Deps{Pool: d.Pool, Redis: rdb, OTPs: otps, Contact: codes, Passwords: passwords}
	if lim != nil && lim.reset.PerIP.Limit > 0 {
		deps.Limiter, deps.Limits = lim.limiter, lim.reset
	}
	resets := recovery.New(deps)
	t.Cleanup(resets.Wait)
	// The test server's host is an IP address, which cannot be an rp.id.
	passkeys, err := mfa.NewPasskeys(d.Pool, rdb, mfa.PasskeyConfig{RPID: rpID, Origin: srv.URL, Name: "Central IAM"})
	if err != nil {
		t.Fatal(err)
	}
	admins := platformadmin.New(platformadmin.Deps{Pool: d.Pool, Redis: rdb, Sessions: sessions, MFA: factors, Passkeys: passkeys, Keys: keys})
	accounts := account.New(account.Deps{
		Pool: d.Pool, Redis: rdb, Passwords: passwords, MFA: factors, Passkeys: passkeys, Contact: codes, Sessions: sessions,
		MinPassword: resets.AccountMinLength, PhoneRegion: "ET", Admins: admins,
	})
	people := onboarding.New(d.Pool, passwords, codes.Sends)
	operations := &httpapi.Server{Onboarding: people, Pool: d.Pool, Webhooks: webhooks.New(keyring, true), Account: accounts, Admin: admins, Contact: codes}
	login, err := web.NewLogin(web.LoginConfig{
		Requests: provider, Pool: d.Pool, Passwords: passwords, Recovery: resets, Sessions: sessions,
		MFA: factors, Passkeys: passkeys, Invitations: people, Accounts: accounts, Admin: admins, API: operations,
		Issuer: srv.URL, CSRFKey: csrfKey, Contact: codes, PhoneRegion: "ET",
		Limits: func() web.LoginLimits {
			if lim == nil {
				return web.LoginLimits{}
			}
			return lim.login
		}(),
	})
	if err != nil {
		t.Fatal(err)
	}
	handler = server.NewHandler(server.Deps{
		Metrics: telemetry.NewMetrics(), Readiness: telemetry.NewReadiness(time.Second),
		OIDC: provider.Handler(), Login: login.Handler(),
	})
	return &env{login: login, admins: admins, passkeys: passkeys, rotating: signer, accounts: accounts, keyring: keyring, provider: provider, signer: signer, clientID: cid, srv: srv, d: d, rdb: rdb, acct: acc, tenantID: tenantID, out: out, mfa: factors, resets: resets, contact: codes, passwords: passwords}
}

// browser is a client with cookies that does not follow redirects.
type browser struct {
	e *env
	c *http.Client
}

func (e *env) browser(_ *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	c := *e.srv.Client() // a copy: Client() returns one shared client
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{e: e, c: &c}
}

type response struct {
	status int
	header http.Header
	body   string
}

func (b *browser) do(t *testing.T, method, path string, form url.Values, mutate func(*http.Request)) response {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	target := path
	if !strings.HasPrefix(path, "http") {
		target = b.e.srv.URL + path
	}
	req, _ := http.NewRequest(method, target, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", b.e.srv.URL)
	}
	if mutate != nil {
		mutate(req)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return response{status: resp.StatusCode, header: resp.Header, body: string(raw)}
}

// start runs /oauth/authorize and returns the sign-in request ID.
func (b *browser) start(t *testing.T, extra url.Values) string {
	t.Helper()
	q := url.Values{
		"response_type": {"code"}, "client_id": {b.e.clientID}, "redirect_uri": {redirectURI},
		"scope": {"openid email"}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	r := b.do(t, "GET", oidcprovider.AuthorizePath+"?"+q.Encode(), nil, nil)
	loc, err := url.Parse(r.header.Get("Location"))
	if r.status != http.StatusFound || err != nil || loc.Path != web.LoginPath {
		t.Fatalf("authorize = %d %s", r.status, r.header.Get("Location"))
	}
	return loc.Query().Get("authRequest")
}

// inlineScriptRe finds a script element that is not one of our files.
var inlineScriptRe = regexp.MustCompile(`<script(>| [^s]| src="[^/]| src="//)`)

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfOf(t *testing.T, body string) string {
	t.Helper()
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no csrf token in page:\n%s", body)
	}
	return m[1]
}

// toPassword opens the login page and submits the email; it returns the
// password page.
func (b *browser) toPassword(t *testing.T, id, email string) response {
	t.Helper()
	page := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil)
	if page.status != http.StatusOK {
		t.Fatalf("login page = %d", page.status)
	}
	return b.do(t, "POST", "/login/identifier", url.Values{"authRequest": {id}, "csrf": {csrfOf(t, page.body)}, "identifier": {email}}, nil)
}

func (b *browser) submitPassword(t *testing.T, id string, passwordPage response, email, password string) response {
	t.Helper()
	return b.do(t, "POST", "/login/password", url.Values{
		"authRequest": {id}, "csrf": {csrfOf(t, passwordPage.body)}, "identifier": {email}, "password": {password},
	}, nil)
}

func TestLoginEndToEnd(t *testing.T) {
	e := newEnv(t, identity.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	b := e.browser(t)
	id := b.start(t, nil)

	page := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, `name="identifier"`) {
		t.Fatalf("identifier page = %d", page.status)
	}
	// docs/08 §4: no framing, no inline script or style, not cached.
	csp := page.header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	// same-origin, not no-referrer: browsers send "Origin: null" on form
	// posts under no-referrer, which the origin check must refuse.
	if strings.Contains(csp, "unsafe-inline") || page.header.Get("X-Frame-Options") != "DENY" ||
		page.header.Get("Cache-Control") != "no-store" || page.header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("headers: %v", page.header)
	}
	if inlineScriptRe.MatchString(page.body) || strings.Contains(page.body, "style=") || strings.Contains(page.body, "<style") {
		t.Error("page has inline script or style")
	}

	pw := b.toPassword(t, id, "ANA@example.com ")
	if pw.status != http.StatusOK || !strings.Contains(pw.body, "Signing in as "+userEmail) {
		t.Fatalf("password page = %d\n%s", pw.status, pw.body)
	}
	wrong := b.submitPassword(t, id, pw, userEmail, "not the password")
	if wrong.status != http.StatusOK || !strings.Contains(wrong.body, "The sign-in details or password are incorrect.") {
		t.Fatalf("wrong password = %d", wrong.status)
	}

	ok := b.submitPassword(t, id, wrong, userEmail, userPassword)
	if ok.status != http.StatusSeeOther || !strings.Contains(ok.header.Get("Location"), oidcprovider.AuthorizePath+"/callback") {
		t.Fatalf("right password = %d %s\n%s", ok.status, ok.header.Get("Location"), ok.body)
	}
	cookie := ""
	for _, c := range ok.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, session.CookieName+"=") {
			cookie = c
		}
	}
	for _, attr := range []string{"Path=/", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(cookie, attr) {
			t.Errorf("session cookie %q lacks %s", cookie, attr)
		}
	}

	cb := b.do(t, "GET", ok.header.Get("Location"), nil, nil)
	loc, _ := url.Parse(cb.header.Get("Location"))
	if cb.status != http.StatusFound || loc.Query().Get("code") == "" || loc.Query().Get("state") != "st-1" {
		t.Fatalf("callback = %d %s", cb.status, cb.header.Get("Location"))
	}

	// The session row stores a hash, not the token; audit and outbox.
	ctx := context.Background()
	_ = e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var sessions, succeeded, failed, events, failedEvents int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM iam_sessions WHERE account_id = $1 AND status = 'active'`, e.acct.ID).Scan(&sessions)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'login.succeeded' AND subject_account_id = $1`, e.acct.ID).Scan(&succeeded)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'login.failed' AND subject_account_id = $1`, e.acct.ID).Scan(&failed)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE type = 'login.succeeded'`).Scan(&events)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE type = 'login.failed'`).Scan(&failedEvents)
		if sessions != 1 || succeeded != 1 || failed != 1 || events != 1 || failedEvents != 1 {
			t.Errorf("sessions=%d login.succeeded=%d login.failed=%d outbox succeeded=%d failed=%d", sessions, succeeded, failed, events, failedEvents)
		}
		var leaked int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE strpos(details::text, $1) > 0`, userEmail).Scan(&leaked)
		if leaked != 0 {
			t.Error("an audit event contains the email address")
		}
		return nil
	})

	// The request is used up: going back to the login page shows "expired".
	again := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil)
	if again.status != http.StatusBadRequest || !strings.Contains(again.body, "expired") {
		t.Errorf("used request = %d", again.status)
	}
}

// signedIn runs a full password login in b and returns the code redirect.
func (b *browser) signedIn(t *testing.T) {
	t.Helper()
	id := b.start(t, nil)
	pw := b.toPassword(t, id, userEmail)
	if ok := b.submitPassword(t, id, pw, userEmail, userPassword); ok.status != http.StatusSeeOther {
		t.Fatalf("login = %d", ok.status)
	}
}

func TestSessionReuse(t *testing.T) {
	e := newEnv(t, identity.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	b := e.browser(t)
	b.signedIn(t)

	// docs/04 F1: a valid IAM Session skips credential entry.
	id := b.start(t, nil)
	r := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil)
	if r.status != http.StatusSeeOther || !strings.Contains(r.header.Get("Location"), oidcprovider.AuthorizePath+"/callback") {
		t.Fatalf("with a session = %d %s", r.status, r.header.Get("Location"))
	}
	cb := b.do(t, "GET", r.header.Get("Location"), nil, nil)
	if loc, _ := url.Parse(cb.header.Get("Location")); loc == nil || loc.Query().Get("code") == "" {
		t.Fatalf("callback after reuse = %d %s", cb.status, cb.header.Get("Location"))
	}

	// prompt=login and max_age=0 ask for credentials again.
	for name, extra := range map[string]url.Values{"prompt=login": {"prompt": {"login"}}, "max_age=0": {"max_age": {"0"}}} {
		id := b.start(t, extra)
		if r := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil); r.status != http.StatusOK || !strings.Contains(r.body, `name="identifier"`) {
			t.Errorf("%s: %d, want the identifier form", name, r.status)
		}
	}
	// Another browser has no session: the form.
	other := e.browser(t)
	id2 := other.start(t, nil)
	if r := other.do(t, "GET", web.LoginPath+"?authRequest="+id2, nil, nil); r.status != http.StatusOK {
		t.Errorf("other browser = %d", r.status)
	}
	// A disabled Account's session is not reused.
	ctx := context.Background()
	_ = e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE accounts SET status = 'disabled' WHERE id = $1`, e.acct.ID)
		return err
	})
	id3 := b.start(t, nil)
	if r := b.do(t, "GET", web.LoginPath+"?authRequest="+id3, nil, nil); r.status != http.StatusOK {
		t.Errorf("disabled account's session reused: %d", r.status)
	}
}

func TestSecondTabCannotCompleteTheSameRequest(t *testing.T) {
	e := newEnv(t, identity.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	b := e.browser(t)
	id := b.start(t, nil)
	tab1 := b.toPassword(t, id, userEmail)
	tab2 := b.toPassword(t, id, userEmail)
	if r := b.submitPassword(t, id, tab1, userEmail, userPassword); r.status != http.StatusSeeOther {
		t.Fatalf("first tab = %d", r.status)
	}
	if r := b.submitPassword(t, id, tab2, userEmail, userPassword); r.status != http.StatusBadRequest || !strings.Contains(r.body, "expired") {
		t.Fatalf("second tab = %d", r.status)
	}
	ctx := context.Background()
	_ = e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var sessions, succeeded int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM iam_sessions WHERE account_id = $1`, e.acct.ID).Scan(&sessions)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'login.succeeded'`).Scan(&succeeded)
		if sessions != 1 || succeeded != 1 {
			t.Errorf("sessions=%d login.succeeded=%d after a refused second tab, want 1 and 1", sessions, succeeded)
		}
		return nil
	})
}

// normalise removes what legitimately differs between two password pages:
// the typed address and the per-request CSRF token.
func normalise(body, email string) string {
	return csrfRe.ReplaceAllString(strings.ReplaceAll(body, email, "EMAIL"), "CSRF")
}

func TestUnknownAndKnownLookTheSame(t *testing.T) {
	e := newEnv(t, identity.DefaultArgon2)
	b := e.browser(t)
	id := b.start(t, nil)
	const ghost = "nobody@example.com"

	knownPW := b.toPassword(t, id, userEmail)
	unknownPW := b.toPassword(t, id, ghost)
	if knownPW.status != unknownPW.status || normalise(knownPW.body, userEmail) != normalise(unknownPW.body, ghost) {
		t.Fatal("the password page differs for a known and an unknown address")
	}

	timeIt := func(email string) (response, time.Duration) {
		var last response
		start := time.Now()
		for range 4 {
			pw := b.toPassword(t, id, email)
			last = b.submitPassword(t, id, pw, email, "a wrong password")
		}
		return last, time.Since(start) / 4
	}
	known, kt := timeIt(userEmail)
	unknown, ut := timeIt(ghost)
	if known.status != unknown.status || normalise(known.body, userEmail) != normalise(unknown.body, ghost) {
		t.Fatal("a failed login differs for a known and an unknown address")
	}
	t.Logf("failed login: known %v, unknown %v", kt, ut)
	if ratio := float64(ut) / float64(kt); ratio < 0.6 || ratio > 1.6 {
		t.Errorf("timing differs: known %v, unknown %v", kt, ut)
	}
}

func TestCSRFAndOriginChecks(t *testing.T) {
	e := newEnv(t, identity.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	b := e.browser(t)
	id := b.start(t, nil)
	page := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil)
	token := csrfOf(t, page.body)
	form := func(csrf string) url.Values {
		return url.Values{"authRequest": {id}, "csrf": {csrf}, "identifier": {userEmail}}
	}
	other := b.start(t, nil)

	cases := map[string]response{
		"no token":           b.do(t, "POST", "/login/identifier", form(""), nil),
		"wrong token":        b.do(t, "POST", "/login/identifier", form("AAAA"), nil),
		"other request":      b.do(t, "POST", "/login/identifier", url.Values{"authRequest": {other}, "csrf": {token}, "identifier": {userEmail}}, nil),
		"foreign origin":     b.do(t, "POST", "/login/identifier", form(token), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.com") }),
		"opaque origin":      b.do(t, "POST", "/login/identifier", form(token), func(r *http.Request) { r.Header.Set("Origin", "null") }),
		"no origin, no site": b.do(t, "POST", "/login/identifier", form(token), func(r *http.Request) { r.Header.Del("Origin") }),
		"cross-site fetch": b.do(t, "POST", "/login/identifier", form(token), func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}),
	}
	for name, r := range cases {
		if r.status != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, r.status)
		}
	}
	// Another browser (no CSRF cookie) cannot reuse this page's token.
	if r := e.browser(t).do(t, "POST", "/login/identifier", form(token), nil); r.status != http.StatusForbidden {
		t.Errorf("token from another browser: %d", r.status)
	}
	// The same form from our origin passes.
	if r := b.do(t, "POST", "/login/identifier", form(token), nil); r.status != http.StatusOK {
		t.Errorf("valid post: %d", r.status)
	}
	// A browser that sends Sec-Fetch-Site instead of Origin passes too.
	if r := b.do(t, "POST", "/login/identifier", form(token), func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}); r.status != http.StatusOK {
		t.Errorf("same-origin fetch: %d", r.status)
	}
}

func TestAmharicAndStatic(t *testing.T) {
	e := newEnv(t, identity.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	b := e.browser(t)
	id := b.start(t, nil)
	am := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, func(r *http.Request) { r.Header.Set("Accept-Language", "am-ET,am;q=0.9,en;q=0.5") })
	if !strings.Contains(am.body, `<html lang="am">`) || !strings.Contains(am.body, "የኢሜይል አድራሻ") {
		t.Errorf("Accept-Language am not used:\n%s", am.body)
	}
	// The Client's ui_locales wins over the browser.
	id2 := b.start(t, url.Values{"ui_locales": {"am"}})
	if p := b.do(t, "GET", web.LoginPath+"?authRequest="+id2, nil, nil); !strings.Contains(p.body, `<html lang="am">`) {
		t.Error("ui_locales=am not used")
	}
	css := b.do(t, "GET", "/login/static/login.css", nil, nil)
	if css.status != http.StatusOK || !strings.HasPrefix(css.header.Get("Content-Type"), "text/css") {
		t.Errorf("stylesheet = %d %s", css.status, css.header.Get("Content-Type"))
	}
	if r := b.do(t, "GET", web.LoginPath+"?authRequest=nope", nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("unknown request = %d", r.status)
	}
}

// TestMessageFilesMatch: every English message has an Amharic translation
// and the other way round.
func TestMessageFilesMatch(t *testing.T) {
	load := func(name string) map[string]string {
		b, err := os.ReadFile("locales/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]string
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	en, am := load("active.en.json"), load("active.am.json")
	for k := range en {
		if am[k] == "" {
			t.Errorf("am lacks %q", k)
		}
	}
	for k := range am {
		if en[k] == "" {
			t.Errorf("en lacks %q", k)
		}
	}
}

// TestPromptNone covers OIDC Core §3.1.2.6: no interaction, the browser's
// IAM Session or login_required.
func TestPromptNone(t *testing.T) {
	e := newEnv(t, fastArgon2)
	none := url.Values{"prompt": {"none"}}
	loginPage := func(b *browser, extra url.Values) response {
		t.Helper()
		id := b.start(t, extra)
		return b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil)
	}
	isError := func(r response, want string) {
		t.Helper()
		loc, _ := url.Parse(r.header.Get("Location"))
		if r.status != http.StatusSeeOther || loc == nil || !strings.HasPrefix(r.header.Get("Location"), redirectURI) ||
			loc.Query().Get("error") != want || loc.Query().Get("state") != "st-1" || loc.Query().Get("code") != "" {
			t.Fatalf("got %d %s, want a redirect with error=%s", r.status, r.header.Get("Location"), want)
		}
	}

	// No session: back to the Client with login_required, no form.
	b := e.browser(t)
	isError(loginPage(b, none), "login_required")

	// Signed in: a code without any page.
	tr := b.exchange(t, b.code(t, "openid email"))
	r := loginPage(b, none)
	if r.status != http.StatusSeeOther || !strings.Contains(r.header.Get("Location"), oidcprovider.AuthorizePath+"/callback") {
		t.Fatalf("prompt=none with a session = %d %s", r.status, r.header.Get("Location"))
	}
	// The session's own id_token_hint is fine.
	if r := loginPage(b, url.Values{"prompt": {"none"}, "id_token_hint": {tr.IDToken}}); r.status != http.StatusSeeOther ||
		!strings.Contains(r.header.Get("Location"), oidcprovider.AuthorizePath+"/callback") {
		t.Fatalf("prompt=none with a matching hint = %d %s", r.status, r.header.Get("Location"))
	}
	// max_age exceeded cannot be satisfied without interaction.
	isError(loginPage(b, url.Values{"prompt": {"none"}, "max_age": {"0"}}), "login_required")

	// A hint for another Account than the session's: login_required.
	other := e.browser(t)
	e.newAccount(t, "other@example.com")
	id := other.start(t, nil)
	pw := other.toPassword(t, id, "other@example.com")
	if ok := other.submitPassword(t, id, pw, "other@example.com", userPassword); ok.status != http.StatusSeeOther {
		t.Fatalf("other login = %d", ok.status)
	}
	isError(loginPage(other, url.Values{"prompt": {"none"}, "id_token_hint": {tr.IDToken}}), "login_required")
}

// addMember makes the Account an active Member of the Tenant (Active
// Tenant resolution requires one).
func addMember(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID) error {
	_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
		TenantID: tenantID, AccountID: accountID, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed,
	}, audit.Actor{Type: audit.ActorSystem})
	return err
}

// newAccount adds an active Account with a verified email and the test
// password, an active Member of the login Tenant.
func (e *env) newAccount(t *testing.T, email string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}
	var acc identity.Account
	err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var ident identity.Identifier
		var err error
		acc, ident, err = identity.CreateAccount(ctx, tx, identity.NewAccount{Email: email, Status: identity.StatusActive}, system)
		if err != nil {
			return err
		}
		if _, err = identity.MarkVerified(ctx, tx, ident.ID, system); err != nil {
			return err
		}
		return addMember(ctx, tx, e.tenantID, acc.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	hasher, _ := identity.NewHasher(fastArgon2, identity.DefaultPool)
	if err := identity.NewPasswords(e.d.Pool, hasher, identity.NewBreachCheck(nil), nil).Set(ctx, acc.ID, userPassword, 8, system); err != nil {
		t.Fatal(err)
	}
	return acc.ID
}
