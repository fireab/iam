package web_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
)

// limitedCall is one API call; key is its Idempotency-Key, if any.
func limitedCall(t *testing.T, h http.Handler, method, target, tok, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	r.Header = bearer(tok)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func wantLimit(t *testing.T, name string, rec *httptest.ResponseRecorder, status int, limit, remaining string) {
	t.Helper()
	h := rec.Header()
	if rec.Code != status || h.Get("RateLimit-Limit") != limit || h.Get("RateLimit-Remaining") != remaining {
		t.Errorf("%s = %d %v, want %d with %s of %s left", name, rec.Code, h, status, remaining, limit)
	}
	if reset, _ := strconv.Atoi(h.Get("RateLimit-Reset")); limit != "" && (reset < 1 || reset > 60) {
		t.Errorf("%s: RateLimit-Reset %q", name, h.Get("RateLimit-Reset"))
	}
}

func TestAPILimitPerServiceClient(t *testing.T) {
	e := newEnv(t, fastArgon2)
	one, two := e.newBackend(t, e.tenantID, nil), e.newBackend(t, e.tenantID, nil)
	h := e.limitedAPI(t, httpapi.Limits{Limiter: ratelimit.New(e.rdb), PerClient: ratelimit.Rule{Limit: 4, Window: time.Minute}, PerAccount: roomy})
	tok := one.token(t, "users:read")
	const members = "/api/v1/members"

	wantLimit(t, "first", limitedCall(t, h, "GET", members, tok, "", ""), 200, "4", "3")
	wantLimit(t, "missing scope", limitedCall(t, h, "GET", "/api/v1/policy", tok, "", ""), 403, "4", "2")
	wantLimit(t, "bad cursor", limitedCall(t, h, "GET", members+"?cursor=x", tok, "", ""), 400, "4", "1")
	// Not authenticated: neither limited nor counted.
	wantLimit(t, "no token", limitedCall(t, h, "GET", members, "nope", "", ""), 401, "", "")
	wantLimit(t, "unknown path", limitedCall(t, h, "GET", "/api/v1/nope", tok, "", ""), 404, "", "")
	wantLimit(t, "last", limitedCall(t, h, "GET", members, tok, "", ""), 200, "4", "0")

	over := limitedCall(t, h, "GET", members, tok, "", "")
	wantLimit(t, "over", over, 429, "4", "0")
	if over.Header().Get("Retry-After") != over.Header().Get("RateLimit-Reset") || !strings.Contains(over.Body.String(), `/errors/rate_limited"`) {
		t.Errorf("over = %v %s", over.Header(), over.Body)
	}
	// Another token of the same Client shares the limit; another Client of the
	// same Tenant has its own.
	wantLimit(t, "a new token", limitedCall(t, h, "GET", members, one.token(t, "users:read"), "", ""), 429, "4", "0")
	wantLimit(t, "another Client", limitedCall(t, h, "GET", members, two.token(t, "users:read"), "", ""), 200, "4", "3")
}

// TestAPILimitLeavesTheKeyUnused: a POST refused by the limit runs when it is
// repeated with the same key, and a kept answer is answered with fresh headers.
func TestAPILimitLeavesTheKeyUnused(t *testing.T) {
	e := newEnv(t, fastArgon2)
	s := e.newBackend(t, e.tenantID, nil)
	tok, key := s.token(t, "users:create"), uuid.NewString()
	const body = `{"identifier":{"kind":"email","value":"limited@example.com"}}`
	limiter := ratelimit.New(e.rdb)
	tight := e.limitedAPI(t, httpapi.Limits{Limiter: limiter, PerClient: ratelimit.Rule{Limit: 1, Window: time.Minute}, PerAccount: roomy})
	wide := e.limitedAPI(t, httpapi.Limits{Limiter: limiter, PerClient: ratelimit.Rule{Limit: 10, Window: time.Minute}, PerAccount: roomy})

	wantLimit(t, "uses it up", limitedCall(t, tight, "GET", "/api/v1/members", tok, "", ""), 403, "1", "0")
	wantLimit(t, "refused", limitedCall(t, tight, "POST", "/api/v1/users", tok, key, body), 429, "1", "0")
	first := limitedCall(t, wide, "POST", "/api/v1/users", tok, key, body)
	wantLimit(t, "repeated", first, 202, "10", "8")
	again := limitedCall(t, wide, "POST", "/api/v1/users", tok, key, body)
	wantLimit(t, "kept answer", again, 202, "10", "7")
	if again.Body.String() != first.Body.String() {
		t.Errorf("the kept answer differs: %s, first %s", again.Body, first.Body)
	}
}

func TestAPILimitPerAccount(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	b.signedIn(t)
	h := e.limitedAPI(t, httpapi.Limits{Limiter: ratelimit.New(e.rdb), PerClient: roomy, PerAccount: ratelimit.Rule{Limit: 1, Window: time.Minute}})
	target := "inv_" + uuid.NewString() + ":accept"
	if status, code, _ := b.me(t, h, target, nil); status != 404 {
		t.Fatalf("first = %d %s, want 404", status, code)
	}
	if status, code, _ := b.me(t, h, target, nil); status != 429 || code != "rate_limited" {
		t.Errorf("second = %d %s, want 429 rate_limited", status, code)
	}
}

// TestAPIWithoutRedis: the limits fail open (ADR 0006), without headers.
func TestAPIWithoutRedis(t *testing.T) {
	dead, err := redis.Open(config.Secret("redis://127.0.0.1:1/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dead.Close() }()
	e := newEnv(t, fastArgon2)
	// Not limitedAPI: it wants the headers on every answer.
	h := e.uncheckedAPI(t, httpapi.Limits{Limiter: ratelimit.New(dead), PerClient: ratelimit.Rule{Limit: 1, Window: time.Minute}, PerAccount: roomy})
	tok := e.newBackend(t, e.tenantID, nil).token(t, "users:read")
	for range 2 {
		wantLimit(t, "Redis down", limitedCall(t, h, "GET", "/api/v1/members", tok, "", ""), 200, "", "")
	}
}
