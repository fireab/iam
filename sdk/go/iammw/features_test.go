package iammw_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

// ---- introspection ---------------------------------------------------------

func introspectionSetup(t *testing.T, auth iammw.ClientAuth) (*iammw.Verifier, *testIAM, string, *atomic.Int32) {
	t.Helper()
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{
		Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now,
		Introspection: &iammw.Introspection{Auth: auth, Timeout: 150 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	return v, iam, "Bearer " + mint(t, key, "k1", claimsFor(iam.URL, clock.Now())), &calls
}

func answer(iam *testIAM, calls *atomic.Int32, f func(w http.ResponseWriter, r *http.Request)) {
	iam.introspect = func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		f(w, r)
	}
}

func active(iam *testIAM, extra map[string]any) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		ans := map[string]any{"active": true, "iss": iam.URL, "sub": account, "aud": []string{apiAud}, "tenant_id": tenantA}
		for k, v := range extra {
			ans[k] = v
		}
		_ = json.NewEncoder(w).Encode(ans)
	}
}

func TestIntrospectionActiveAndCurrentRoles(t *testing.T) {
	v, iam, tok, calls := introspectionSetup(t, iammw.ClientSecretBasic("inventory-web", "s3cret"))
	answer(iam, calls, active(iam, map[string]any{"roles": []string{}, "permissions": []string{"inventory:read"}}))
	code, _, p := serve(t, v, tok)
	if code != 200 || p == nil {
		t.Fatalf("active token: %d", code)
	}
	// What the Member holds now replaces what the token was issued with.
	if p.HasPermission("inventory:write") || !p.HasPermission("inventory:read") || p.HasRole("manager") {
		t.Fatalf("principal after introspection: %+v", p)
	}
	// No cache: every request asks.
	serve(t, v, tok)
	serve(t, v, tok)
	if calls.Load() != 3 {
		t.Fatalf("%d introspection calls for 3 requests", calls.Load())
	}
	// Without roles in the answer the token's own stay.
	answer(iam, calls, active(iam, nil))
	if _, _, p := serve(t, v, tok); p == nil || !p.HasPermission("inventory:write") {
		t.Fatalf("token permissions lost: %+v", p)
	}
}

func TestIntrospectionRefusalsAndErrors(t *testing.T) {
	v, iam, tok, calls := introspectionSetup(t, iammw.ClientSecretBasic("inventory-web", "s3cret"))
	cases := []struct {
		name string
		f    func(w http.ResponseWriter, r *http.Request)
		want int
		err  string
	}{
		{"inactive", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"active":false}`)) }, 401, "invalid_token"},
		{"another tenant", active(iam, map[string]any{"tenant_id": tenantB}), 401, "invalid_token"},
		{"another audience", active(iam, map[string]any{"aud": []string{"someone-else"}}), 401, "invalid_token"},
		{"another issuer", active(iam, map[string]any{"iss": "https://evil.example.com"}), 401, "invalid_token"},
		{"another subject", active(iam, map[string]any{"sub": "acc_other"}), 401, "invalid_token"},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusInternalServerError) }, 503, ""},
		{"invalid_client", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		}, 503, ""},
		{"unauthorized_client", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":"unauthorized_client"}`, http.StatusForbidden)
		}, 503, ""},
		{"rate limited", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "slow down", http.StatusTooManyRequests) }, 503, ""},
		{"not json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, 503, ""},
		{"no active member", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }, 503, ""},
		{"too slow", func(http.ResponseWriter, *http.Request) { time.Sleep(600 * time.Millisecond) }, 503, ""},
	}
	for _, c := range cases {
		answer(iam, calls, c.f)
		code, www, p := serve(t, v, tok)
		if code != c.want || p != nil {
			t.Errorf("%s: %d (handler ran: %v), want %d", c.name, code, p != nil, c.want)
		}
		if c.err != "" && !strings.Contains(www, `error="`+c.err+`"`) {
			t.Errorf("%s: WWW-Authenticate %q", c.name, www)
		}
		if c.want == 503 && strings.Contains(www, "invalid_token") {
			t.Errorf("%s: an outage is not the client's fault: %q", c.name, www)
		}
	}
	// A refused introspection never runs when the token is bad already.
	before := calls.Load()
	serve(t, v, "Bearer not-a-token")
	if calls.Load() != before {
		t.Error("introspection called for a token that failed §3")
	}
}

func TestIntrospectionClientAuthentication(t *testing.T) {
	// client_secret_basic
	v, iam, tok, calls := introspectionSetup(t, iammw.ClientSecretBasic("inventory-web", "s3cret"))
	var sawAuth, sawToken, sawHint, sawType string
	answer(iam, calls, func(w http.ResponseWriter, r *http.Request) {
		sawAuth, sawType = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		_ = r.ParseForm()
		sawToken, sawHint = r.PostForm.Get("token"), r.PostForm.Get("token_type_hint")
		active(iam, nil)(w, r)
	})
	if code, _, _ := serve(t, v, tok); code != 200 {
		t.Fatalf("basic: %d", code)
	}
	if sawAuth != "Basic "+base64.StdEncoding.EncodeToString([]byte("inventory-web:s3cret")) ||
		sawType != "application/x-www-form-urlencoded" || sawToken != strings.TrimPrefix(tok, "Bearer ") || sawHint != "access_token" {
		t.Errorf("basic request: %q %q hint %q token ok %v", sawAuth, sawType, sawHint, sawToken == strings.TrimPrefix(tok, "Bearer "))
	}
	// client_secret_post
	v, iam, tok, calls = introspectionSetup(t, iammw.ClientSecretPost("inventory-web", "s3cret"))
	var form url.Values
	answer(iam, calls, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		if r.Header.Get("Authorization") != "" {
			t.Error("client_secret_post sent a Basic header too")
		}
		active(iam, nil)(w, r)
	})
	if code, _, _ := serve(t, v, tok); code != 200 || form.Get("client_id") != "inventory-web" || form.Get("client_secret") != "s3cret" {
		t.Errorf("post: %d %v", code, form)
	}
	// private_key_jwt: a signed assertion, a new one every call.
	clientKey := newKey(t)
	v, iam, tok, calls = introspectionSetup(t, iammw.PrivateKeyJWT("inventory-web", "client-key-1", clientKey))
	var assertions []string
	answer(iam, calls, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || r.PostForm.Get("client_secret") != "" {
			t.Errorf("assertion form: %v", r.PostForm)
		}
		assertions = append(assertions, r.PostForm.Get("client_assertion"))
		active(iam, nil)(w, r)
	})
	serve(t, v, tok)
	serve(t, v, tok)
	if len(assertions) != 2 || assertions[0] == assertions[1] {
		t.Fatalf("assertions %d, distinct %v", len(assertions), len(assertions) == 2 && assertions[0] != assertions[1])
	}
	jws, err := jose.ParseSignedCompact(assertions[0], []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jws.Verify(&clientKey.PublicKey)
	if err != nil || jws.Signatures[0].Header.KeyID != "client-key-1" {
		t.Fatalf("assertion signature: %v kid %q", err, jws.Signatures[0].Header.KeyID)
	}
	var c struct {
		Iss, Sub, Aud, Jti string
		Iat, Exp           int64
	}
	if json.Unmarshal(payload, &c) != nil || c.Iss != "inventory-web" || c.Sub != "inventory-web" || c.Aud != iam.URL || c.Jti == "" || c.Exp-c.Iat > 300 {
		t.Errorf("assertion claims: %+v", c)
	}
	// Bad configuration.
	if _, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Introspection: &iammw.Introspection{}}); err == nil {
		t.Error("introspection without client authentication was accepted")
	}
	if _, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA),
		Introspection: &iammw.Introspection{Auth: iammw.ClientSecretBasic("a", "b"), Endpoint: "http://iam.example.com/introspect"}}); err == nil {
		t.Error("a plain http introspection endpoint was accepted")
	}
	// A key type we cannot sign with is a refusal, never a free pass.
	v, iam, tok, calls = introspectionSetup(t, iammw.PrivateKeyJWT("inventory-web", "k", "not a key"))
	answer(iam, calls, active(iam, nil))
	if code, _, _ := serve(t, v, tok); code != 503 {
		t.Errorf("unusable client key: %d", code)
	}
}

// ---- back-channel logout -----------------------------------------------------

type logoutRig struct {
	iam   *testIAM
	v     *iammw.Verifier
	clock *fakeClock
	ends  []string
	h     http.Handler
	tok   func(mod func(c map[string]any), typ string) string
}

func newLogoutRig(t *testing.T) *logoutRig {
	t.Helper()
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	r := &logoutRig{iam: iam, v: v, clock: clock}
	r.h = v.BackchannelLogout(iammw.LogoutConfig{ClientID: "web-app", End: func(_ context.Context, sid, sub string) error {
		r.ends = append(r.ends, sid+"|"+sub)
		return nil
	}})
	r.tok = func(mod func(c map[string]any), typ string) string {
		c := map[string]any{
			"iss": iam.URL, "aud": "web-app", "sub": account, "sid": "sid-77", "jti": "lt-" + strconv.Itoa(len(r.ends)) + "-" + typ,
			"iat": clock.Now().Unix(), "exp": clock.Now().Add(2 * time.Minute).Unix(),
			"events": map[string]any{iammw.BackchannelLogoutEvent: map[string]any{}},
		}
		if mod != nil {
			mod(c)
		}
		return mintTyp(t, key, "k1", typ, c)
	}
	return r
}

func (r *logoutRig) post(token string) int {
	form := url.Values{}
	if token != "" {
		form.Set("logout_token", token)
	}
	req := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Header().Get("Cache-Control") != "no-store" {
		panic("logout answer without no-store")
	}
	return rec.Code
}

func TestBackchannelLogout(t *testing.T) {
	r := newLogoutRig(t)
	good := r.tok(nil, "logout+jwt")
	if code := r.post(good); code != 200 || len(r.ends) != 1 || r.ends[0] != "sid-77|"+account {
		t.Fatalf("valid token: %d, ended %v", code, r.ends)
	}
	// The same token again: nothing more happens, the answer is the same.
	if code := r.post(good); code != 200 || len(r.ends) != 1 {
		t.Fatalf("repeated token: %d, ended %v", code, r.ends)
	}
	for name, tok := range map[string]string{
		"an ID token typ":  r.tok(nil, "JWT"),
		"an access typ":    r.tok(nil, "at+jwt"),
		"another audience": r.tok(func(c map[string]any) { c["aud"] = "other-app" }, "logout+jwt"),
		"another issuer":   r.tok(func(c map[string]any) { c["iss"] = "https://evil.example.com" }, "logout+jwt"),
		"a nonce":          r.tok(func(c map[string]any) { c["nonce"] = "n" }, "logout+jwt"),
		"no events":        r.tok(func(c map[string]any) { delete(c, "events") }, "logout+jwt"),
		"another event":    r.tok(func(c map[string]any) { c["events"] = map[string]any{"http://example.com/other": map[string]any{}} }, "logout+jwt"),
		"no sid":           r.tok(func(c map[string]any) { delete(c, "sid") }, "logout+jwt"),
		"no jti":           r.tok(func(c map[string]any) { delete(c, "jti") }, "logout+jwt"),
		"expired":          r.tok(func(c map[string]any) { c["exp"] = r.clock.Now().Add(-5 * time.Minute).Unix() }, "logout+jwt"),
		"issued ahead":     r.tok(func(c map[string]any) { c["iat"] = r.clock.Now().Add(5 * time.Minute).Unix() }, "logout+jwt"),
		"no exp":           r.tok(func(c map[string]any) { delete(c, "exp") }, "logout+jwt"),
		"garbage":          "not-a-token",
	} {
		n := len(r.ends)
		if code := r.post(tok); code != 400 || len(r.ends) != n {
			t.Errorf("%s: %d, ended %v", name, code, r.ends[n:])
		}
	}
	// Wrong key: signed by one that is not published.
	other := newKey(t)
	forged := mintTyp(t, other, "k1", "logout+jwt", map[string]any{
		"iss": r.iam.URL, "aud": "web-app", "sub": account, "sid": "sid-1", "jti": "forged",
		"iat": r.clock.Now().Unix(), "exp": r.clock.Now().Add(time.Minute).Unix(),
		"events": map[string]any{iammw.BackchannelLogoutEvent: map[string]any{}},
	})
	if n := len(r.ends); r.post(forged) != 400 || len(r.ends) != n {
		t.Error("a forged logout token ended a session")
	}
	// Transport rules.
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logout", nil))
	if rec.Code != 405 || rec.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d", rec.Code)
	}
	if code := r.post(""); code != 400 {
		t.Errorf("no logout_token: %d", code)
	}
	// The token in the query string is ignored.
	req := httptest.NewRequest(http.MethodPost, "/logout?logout_token="+url.QueryEscape(r.tok(func(c map[string]any) { c["jti"] = "viaquery" }, "logout+jwt")), nil)
	rec = httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Errorf("token in the query: %d", rec.Code)
	}
}

func TestBackchannelLogoutRetries(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	failing := true
	var ended int
	h := v.BackchannelLogout(iammw.LogoutConfig{ClientID: "web-app", End: func(context.Context, string, string) error {
		if failing {
			return context.DeadlineExceeded
		}
		ended++
		return nil
	}})
	tok := mintTyp(t, key, "k1", "logout+jwt", map[string]any{
		"iss": iam.URL, "aud": "web-app", "sub": account, "sid": "s", "jti": "retry-me",
		"iat": clock.Now().Unix(), "exp": clock.Now().Add(time.Minute).Unix(),
		"events": map[string]any{iammw.BackchannelLogoutEvent: map[string]any{}},
	})
	send := func() int {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{"logout_token": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	// A failed End is 500, and the IAM's retry must be able to run it again.
	if send() != 500 {
		t.Fatal("a failing End must be answered 500")
	}
	failing = false
	if send() != 200 || ended != 1 {
		t.Fatalf("the retry: ended %d", ended)
	}
	// Keys that cannot be had: 503, the IAM retries.
	down := newIAM(t)
	down.failJWKS.Store(true)
	v2, err := iammw.New(context.Background(), iammw.Config{Issuer: down.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	h = v2.BackchannelLogout(iammw.LogoutConfig{ClientID: "web-app", End: func(context.Context, string, string) error { t.Error("End ran"); return nil }})
	if send() != 503 {
		t.Error("no keys must be 503")
	}
	defer func() {
		if recover() == nil {
			t.Error("a LogoutConfig without End was accepted")
		}
	}()
	v.BackchannelLogout(iammw.LogoutConfig{ClientID: "x"})
}

// ---- webhooks ------------------------------------------------------------------

const whSecret = "whsec_0123456789abcdef"

func signedWebhook(secret string, ts time.Time, body string) *http.Request {
	tsRaw := strconv.FormatInt(ts.Unix(), 10)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(tsRaw + "." + body))
	req := httptest.NewRequest(http.MethodPost, "/hooks", strings.NewReader(body))
	req.Header.Set("X-IAM-Event-Id", "evt_01")
	req.Header.Set("X-IAM-Event-Type", "membership.created")
	req.Header.Set("X-IAM-Timestamp", tsRaw)
	req.Header.Set("X-IAM-Signature", "v1="+hex.EncodeToString(m.Sum(nil)))
	return req
}

func TestVerifyWebhook(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	clock := iammw.WithWebhookClock(func() time.Time { return now })
	body := `{"id":"evt_01","type":"membership.created","tenant_id":"` + tenantA + `","occurred_at":"2027-01-01T11:59:58Z","data":{"membership_id":"mem_1"}}`

	req := signedWebhook(whSecret, now, body)
	ev, err := iammw.VerifyWebhook(whSecret, req, clock)
	if err != nil || ev.ID != "evt_01" || ev.Type != "membership.created" || string(ev.Body) != body || !ev.Timestamp.Equal(now) {
		t.Fatalf("valid delivery: %+v %v", ev, err)
	}
	p, err := ev.Payload()
	if err != nil || p.TenantID != tenantA || p.Type != "membership.created" || !strings.Contains(string(p.Data), "mem_1") {
		t.Fatalf("payload: %+v %v", p, err)
	}
	// The body is put back for the handler.
	var again strings.Builder
	buf := make([]byte, 1024)
	n, _ := req.Body.Read(buf)
	again.Write(buf[:n])
	if again.String() != body {
		t.Fatal("the body was consumed")
	}

	type tc struct {
		name string
		req  func() *http.Request
		opts []iammw.WebhookOption
		want error
	}
	mod := func(f func(r *http.Request)) func() *http.Request {
		return func() *http.Request { r := signedWebhook(whSecret, now, body); f(r); return r }
	}
	for _, c := range []tc{
		{"another secret", func() *http.Request { return signedWebhook("whsec_other", now, body) }, nil, iammw.ErrWebhookSignature},
		{"the secret without its prefix", func() *http.Request { return signedWebhook(strings.TrimPrefix(whSecret, "whsec_"), now, body) }, nil, iammw.ErrWebhookSignature},
		{"a changed body", mod(func(r *http.Request) { r.Body = httptest.NewRequest("POST", "/", strings.NewReader(body+" ")).Body }), nil, iammw.ErrWebhookSignature},
		{"a changed timestamp", mod(func(r *http.Request) { r.Header.Set("X-IAM-Timestamp", strconv.FormatInt(now.Unix()+1, 10)) }), nil, iammw.ErrWebhookSignature},
		{"signature version v2", mod(func(r *http.Request) {
			r.Header.Set("X-IAM-Signature", "v2="+strings.TrimPrefix(r.Header.Get("X-IAM-Signature"), "v1="))
		}), nil, iammw.ErrWebhookSignature},
		{"no version", mod(func(r *http.Request) {
			r.Header.Set("X-IAM-Signature", strings.TrimPrefix(r.Header.Get("X-IAM-Signature"), "v1="))
		}), nil, iammw.ErrWebhookSignature},
		{"two signatures", mod(func(r *http.Request) {
			s := r.Header.Get("X-IAM-Signature")
			r.Header.Set("X-IAM-Signature", s+",v1=00")
		}), nil, iammw.ErrWebhookSignature},
		{"signature not hex", mod(func(r *http.Request) { r.Header.Set("X-IAM-Signature", "v1=zz") }), nil, iammw.ErrWebhookSignature},
		{"six minutes old", func() *http.Request { return signedWebhook(whSecret, now.Add(-6*time.Minute), body) }, nil, iammw.ErrWebhookTimestamp},
		{"six minutes ahead", func() *http.Request { return signedWebhook(whSecret, now.Add(6*time.Minute), body) }, nil, iammw.ErrWebhookTimestamp},
		{"no event id", mod(func(r *http.Request) { r.Header.Del("X-IAM-Event-Id") }), nil, iammw.ErrWebhookMalformed},
		{"no event type", mod(func(r *http.Request) { r.Header.Del("X-IAM-Event-Type") }), nil, iammw.ErrWebhookMalformed},
		{"no signature", mod(func(r *http.Request) { r.Header.Del("X-IAM-Signature") }), nil, iammw.ErrWebhookMalformed},
		{"timestamp not a number", mod(func(r *http.Request) { r.Header.Set("X-IAM-Timestamp", "yesterday") }), nil, iammw.ErrWebhookMalformed},
		{"a body over the limit", func() *http.Request { return signedWebhook(whSecret, now, body) }, []iammw.WebhookOption{iammw.WithWebhookMaxBody(10)}, iammw.ErrWebhookMalformed},
	} {
		_, err := iammw.VerifyWebhook(whSecret, c.req(), append([]iammw.WebhookOption{clock}, c.opts...)...)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// Inside the window, and the tolerance can be narrower but never wider.
	if _, err := iammw.VerifyWebhook(whSecret, signedWebhook(whSecret, now.Add(-4*time.Minute), body), clock); err != nil {
		t.Errorf("four minutes old: %v", err)
	}
	if _, err := iammw.VerifyWebhook(whSecret, signedWebhook(whSecret, now.Add(-4*time.Minute), body), clock, iammw.WithWebhookTolerance(time.Minute)); !errors.Is(err, iammw.ErrWebhookTimestamp) {
		t.Errorf("narrower tolerance: %v", err)
	}
	if _, err := iammw.VerifyWebhook(whSecret, signedWebhook(whSecret, now.Add(-9*time.Minute), body), clock, iammw.WithWebhookTolerance(time.Hour)); !errors.Is(err, iammw.ErrWebhookTimestamp) {
		t.Errorf("a wider tolerance than the contract allows: %v", err)
	}
	if _, err := iammw.VerifyWebhook("", signedWebhook("", now, body), clock); !errors.Is(err, iammw.ErrWebhookSignature) {
		t.Errorf("empty secret: %v", err)
	}
}
