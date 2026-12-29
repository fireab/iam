package web_test

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/web"
)

var roomy = ratelimit.Rule{Limit: 1000, Window: time.Minute}

func TestTokenEndpointLimits(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{provider: oidcprovider.RateLimits{
		TokenIP: ratelimit.Rule{Limit: 3, Window: time.Minute}, TokenClient: roomy, AuthorizeIP: roomy, RevokeIP: roomy,
	}})
	b := e.browser(t)
	form := func() url.Values { return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1.nope"}} }
	for i := range 3 {
		if r, _ := b.tokenAs(e.clientID, form()); r.status == http.StatusTooManyRequests {
			t.Fatalf("request %d limited", i+1)
		}
	}
	req, _ := http.NewRequest("POST", e.srv.URL+oidcprovider.TokenPath, strings.NewReader(form().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	retry, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	if resp.StatusCode != http.StatusTooManyRequests || retry < 1 || retry > 60 {
		t.Fatalf("4th request = %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

func TestTokenClientLimit(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{provider: oidcprovider.RateLimits{
		TokenIP: roomy, TokenClient: ratelimit.Rule{Limit: 2, Window: time.Minute}, AuthorizeIP: roomy, RevokeIP: roomy,
	}})
	b := e.browser(t)
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1.nope"}}
	statuses := []int{}
	for range 3 {
		r, _ := b.tokenAs(e.clientID, form)
		statuses = append(statuses, r.status)
	}
	if statuses[2] != http.StatusTooManyRequests || statuses[0] == http.StatusTooManyRequests {
		t.Fatalf("statuses %v, want the 3rd limited", statuses)
	}
	// Another Client is not affected.
	if r, _ := b.tokenAs(e.otherClient(t), form); r.status == http.StatusTooManyRequests {
		t.Error("another client was limited")
	}
}

func TestUnauthenticatedRequestsDoNotUseClientLimit(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{provider: oidcprovider.RateLimits{
		TokenIP: roomy, TokenClient: ratelimit.Rule{Limit: 2, Window: time.Minute}, AuthorizeIP: roomy, RevokeIP: roomy,
	}})
	b := e.browser(t)
	id, secret := e.newClient(t, clients.TypeConfidential, clients.AuthClientSecretBasic)
	post := func(secret string) int {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1.nope"}}
		req, _ := http.NewRequest("POST", e.srv.URL+oidcprovider.TokenPath, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
		resp, err := b.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	// Requests naming the Client with a wrong secret fail client
	// authentication and do not use up its allowance.
	for i := range 5 {
		if s := post("not-the-secret"); s != http.StatusUnauthorized {
			t.Fatalf("forged request %d = %d, want 401", i+1, s)
		}
	}
	// Authenticated requests count: the 3rd is refused.
	got := []int{post(secret), post(secret), post(secret)}
	if got[0] == http.StatusTooManyRequests || got[1] == http.StatusTooManyRequests || got[2] != http.StatusTooManyRequests {
		t.Fatalf("authenticated statuses %v, want only the 3rd limited", got)
	}
}

func TestIdentifierLockKnownAndUnknownAlike(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{
		provider: oidcprovider.RateLimits{TokenIP: roomy, TokenClient: roomy, AuthorizeIP: roomy, RevokeIP: roomy},
		login: web.LoginLimits{PerIP: roomy, Failures: ratelimit.FailurePolicy{
			Window: 15 * time.Minute, BackoffAfter: 3, BackoffBase: time.Second, BackoffMax: time.Minute,
			LockAfter: 3, LockFor: 15 * time.Minute,
		}},
	})
	b := e.browser(t)
	id := b.start(t, nil)
	attempt := func(email, password string) response {
		pw := b.toPassword(t, id, email)
		return b.submitPassword(t, id, pw, email, password)
	}
	const ghost = "nobody@example.com"
	for range 3 {
		attempt(userEmail, "wrong password one")
		attempt(ghost, "wrong password one")
	}
	known, unknown := attempt(userEmail, "wrong password one"), attempt(ghost, "wrong password one")
	if known.status != http.StatusTooManyRequests || unknown.status != http.StatusTooManyRequests ||
		known.header.Get("Retry-After") == "" || normalise(known.body, userEmail) != normalise(unknown.body, ghost) {
		t.Fatalf("locked known %d / unknown %d differ or are not 429", known.status, unknown.status)
	}
	if !strings.Contains(known.body, "Too many sign-in attempts") {
		t.Errorf("lock page body: %s", known.body)
	}
	// While locked, even the right password is refused.
	if r := attempt(userEmail, userPassword); r.status != http.StatusTooManyRequests {
		t.Fatalf("right password while locked = %d", r.status)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'login.failed' AND details->>'reason' = 'rate_limited'`); n != 2 {
		t.Errorf("%d rate_limited audit events, want one per locked Identifier", n)
	}
}

func TestLoginLimitPerIP(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{
		provider: oidcprovider.RateLimits{TokenIP: roomy, TokenClient: roomy, AuthorizeIP: roomy, RevokeIP: roomy},
		login:    web.LoginLimits{PerIP: ratelimit.Rule{Limit: 2, Window: time.Minute}, Failures: ratelimit.DefaultFailurePolicy},
	})
	b := e.browser(t)
	id := b.start(t, nil)
	b.toPassword(t, id, userEmail)             // post 1
	pw := b.toPassword(t, id, "x@example.com") // post 2
	if r := b.submitPassword(t, id, pw, userEmail, userPassword); r.status != http.StatusTooManyRequests {
		t.Fatalf("3rd sign-in post = %d, want 429", r.status)
	}
}

func TestLoginWorksWithRedisDown(t *testing.T) {
	dead, err := redis.Open(config.Secret("redis://127.0.0.1:1/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dead.Close() }()
	lim := ratelimit.New(dead)
	e := newEnv(t, fastArgon2, envLimits{
		limiter:  lim,
		provider: oidcprovider.RateLimits{TokenIP: roomy, TokenClient: roomy, AuthorizeIP: roomy, RevokeIP: roomy},
		login:    web.LoginLimits{PerIP: roomy, Failures: ratelimit.DefaultFailurePolicy},
	})
	b := e.browser(t)
	if tr := b.exchange(t, b.code(t, "openid email")); tr.status != http.StatusOK {
		t.Fatalf("login with the rate-limit Redis down: %+v", tr)
	}
	var unavailable float64
	for _, c := range lim.Collectors() {
		if n := testutil.CollectAndCount(c, "iam_rate_limit_unavailable_total"); n > 0 {
			unavailable = testutil.ToFloat64(c)
		}
	}
	if unavailable == 0 {
		t.Error("iam_rate_limit_unavailable_total did not increase")
	}
}

// TestTemporaryPasswordLock: guesses at the temporary password of an
// Invitation are counted, and nothing but the right one clears the count.
func TestTemporaryPasswordLock(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{
		provider: oidcprovider.RateLimits{TokenIP: roomy, TokenClient: roomy, AuthorizeIP: roomy, RevokeIP: roomy},
		login: web.LoginLimits{PerIP: roomy, Failures: ratelimit.FailurePolicy{
			Window: 15 * time.Minute, BackoffAfter: 3, BackoffBase: time.Second, BackoffMax: time.Minute,
			LockAfter: 3, LockFor: 15 * time.Minute,
		}},
	})
	a := e.inviteAPI(t, e.tenantID)
	a.create(t, byEmail("temp@example.com", withTemp))
	link := e.link(t, "temp@example.com")
	b := e.browser(t)
	for i, form := range []url.Values{passwords("a wrong one", ownPassword), passwords("a wrong one", "short"), passwords("a wrong one", ownPassword)} {
		if r := b.invite(t, link, "/activate", form); r.status != http.StatusUnprocessableEntity {
			t.Fatalf("guess %d = %d", i+1, r.status)
		}
	}
	if r := b.invite(t, link, "/activate", passwords(tempPassword, ownPassword)); r.status != http.StatusTooManyRequests {
		t.Errorf("after three guesses = %d, want 429", r.status)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'login.failed' AND details->>'reason' = 'rate_limited'`); n != 1 {
		t.Errorf("%d audit events of the lock, want 1", n)
	}
}
