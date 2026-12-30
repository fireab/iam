package iammw_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

// A webhook delivery captured on the wire must not be replayable with a
// fresh event ID: the ID and type headers are unsigned, so they must agree
// with the signed body, and the event the caller gets carries the signed ones.
func TestWebhookHeadersMustMatchSignedBody(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	clock := iammw.WithWebhookClock(func() time.Time { return now })
	body := `{"id":"evt_01","type":"membership.created","tenant_id":"` + tenantA + `","occurred_at":"2027-01-01T11:59:58Z","data":{}}`

	replay := signedWebhook(whSecret, now, body)
	replay.Header.Set("X-IAM-Event-Id", "evt_FRESH") // the same signed delivery, a new ID header
	if _, err := iammw.VerifyWebhook(whSecret, replay, clock); !errors.Is(err, iammw.ErrWebhookMalformed) {
		t.Errorf("a replay with a fresh event ID header: %v", err)
	}
	retyped := signedWebhook(whSecret, now, body)
	retyped.Header.Set("X-IAM-Event-Type", "role.assigned")
	if _, err := iammw.VerifyWebhook(whSecret, retyped, clock); !errors.Is(err, iammw.ErrWebhookMalformed) {
		t.Errorf("a changed type header: %v", err)
	}
	for name, b := range map[string]string{"not JSON": "hello", "no id": `{"type":"membership.created"}`, "an array": `[]`} {
		if _, err := iammw.VerifyWebhook(whSecret, signedWebhook(whSecret, now, b), clock); !errors.Is(err, iammw.ErrWebhookMalformed) {
			t.Errorf("body %s: %v", name, err)
		}
	}
	ev, err := iammw.VerifyWebhook(whSecret, signedWebhook(whSecret, now, body), clock, iammw.WithWebhookMaxBody(0))
	if err != nil || ev.ID != "evt_01" || ev.Type != "membership.created" {
		t.Errorf("a good delivery (zero max body means the default): %+v %v", ev, err)
	}
}

// While one delivery of a logout token is still ending the sessions, a
// duplicate is asked to come back (503): if the first fails the IAM must
// still retry, so it must not have been told "done".
func TestLogoutDuplicateWhileRunning(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan error)
	h := v.BackchannelLogout(iammw.LogoutConfig{ClientID: "web-app", End: func(context.Context, string, string) error {
		started <- struct{}{}
		return <-release
	}})
	tok := mintTyp(t, key, "k1", "logout+jwt", map[string]any{
		"iss": iam.URL, "aud": "web-app", "sub": account, "sid": "s", "jti": "dup",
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
	first := make(chan int, 1)
	go func() { first <- send() }()
	<-started // the first delivery is inside End
	if code := send(); code != http.StatusServiceUnavailable {
		t.Fatalf("a duplicate while the first runs: %d, want 503", code)
	}
	release <- errors.New("database down") // the first fails
	if code := <-first; code != http.StatusInternalServerError {
		t.Fatalf("the first: %d", code)
	}
	// The retry can run, and then a repeat is simply done.
	go func() { <-started; release <- nil }()
	if code := send(); code != http.StatusOK {
		t.Fatalf("the retry: %d", code)
	}
	if code := send(); code != http.StatusOK {
		t.Fatalf("a repeat after success: %d", code)
	}
}

// A burst of tokens with unknown kids makes one fetch, not one per caller.
func TestRefetchLimitHoldsUnderConcurrency(t *testing.T) {
	iam := newIAM(t)
	key := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	c := claimsFor(iam.URL, clock.Now())
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = v.Verify(context.Background(), mint(t, key, "garbage-"+string(rune('a'+i%26)), c))
		}()
	}
	wg.Wait()
	if n := iam.jwksCalls.Load(); n > 2 { // the first fetch at start-up, one for the burst
		t.Fatalf("%d JWKS fetches for a burst inside one interval, want at most 2", n)
	}
}

// Discovery, keys and introspection are read where they are configured; a
// redirect is never followed.
func TestRedirectsAreNotFollowed(t *testing.T) {
	elsewhere := newIAM(t)
	elsewhere.publish(t, "k1")
	iam := newIAM(t)
	iam.discovery = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/.well-known/openid-configuration", http.StatusFound)
	}
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA)})
	if err != nil {
		t.Fatal(err)
	}
	if v.Ready() || elsewhere.discoveryCalls.Load() != 0 {
		t.Fatalf("a redirected discovery document was followed (ready %v, hits %d)", v.Ready(), elsewhere.discoveryCalls.Load())
	}
	// The caller's own client is not changed by it.
	own := &http.Client{}
	if _, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), HTTPClient: own}); err != nil {
		t.Fatal(err)
	}
	if own.CheckRedirect != nil {
		t.Error("the caller's HTTP client was modified")
	}
	// Introspection: a redirected answer is a failure, never an accept.
	good := newIAM(t)
	key := good.publish(t, "k1")
	good.introspect = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/introspect", http.StatusTemporaryRedirect)
	}
	elsewhere.introspect = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"active":true}`)) }
	clock := newClock()
	iv, err := iammw.New(context.Background(), iammw.Config{
		Issuer: good.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now,
		Introspection: &iammw.Introspection{Auth: iammw.ClientSecretBasic("a", "b")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := serve(t, iv, "Bearer "+mint(t, key, "k1", claimsFor(good.URL, clock.Now()))); code != http.StatusServiceUnavailable {
		t.Fatalf("a redirected introspection: %d", code)
	}
}

// One key of a type this library cannot read must not hide a newly published,
// usable one.
func TestUnreadableKeyDoesNotBlockRotation(t *testing.T) {
	iam := newIAM(t)
	k1 := iam.publish(t, "k1")
	clock := newClock()
	v, err := iammw.New(context.Background(), iammw.Config{Issuer: iam.URL, Audience: apiAud, TenantOf: owner(tenantA), Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	k2 := newKey(t)
	good, _ := json.Marshal(jose.JSONWebKey{Key: &k2.PublicKey, KeyID: "k2", Algorithm: "ES256", Use: "sig"})
	old, _ := json.Marshal(jose.JSONWebKey{Key: &k1.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"})
	iam.rawJWKS = func() []byte {
		return []byte(`{"keys":[{"kty":"FUTURE","kid":"odd","x":"y"},` + string(old) + `,` + string(good) + `,"not an object"]}`)
	}
	clock.Advance(2 * time.Minute)
	c := claimsFor(iam.URL, clock.Now())
	if code, _, _ := serve(t, v, "Bearer "+mint(t, k2, "k2", c)); code != http.StatusOK {
		t.Fatalf("a rotated-in key behind an unreadable one: %d", code)
	}
}

func TestIntrospectionNeedsAnEndpointWithStaticKeys(t *testing.T) {
	key := newKey(t)
	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "ES256", Use: "sig"}}}
	cfg := iammw.Config{Issuer: "https://iam.example.test", Audience: apiAud, TenantOf: owner(tenantA), JWKS: set,
		Introspection: &iammw.Introspection{Auth: iammw.ClientSecretBasic("a", "b")}}
	if _, err := iammw.New(context.Background(), cfg); err == nil {
		t.Error("static keys and introspection without an endpoint were accepted: every request would be 503")
	}
	cfg.Introspection.Endpoint = "https://iam.example.test/oauth/introspect"
	if _, err := iammw.New(context.Background(), cfg); err != nil {
		t.Errorf("with an endpoint: %v", err)
	}
}
