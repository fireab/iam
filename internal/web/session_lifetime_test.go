package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/session"
)

// sessionRow is the browser's IAM Session as stored.
type sessionRow struct {
	idleS              int
	lastSeen, idleEnd  time.Time
	expires, createdAt time.Time
}

func (se stepUpEnv) sessionRow(t *testing.T) sessionRow {
	t.Helper()
	var r sessionRow
	if err := se.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT idle_timeout_s, last_seen_at, idle_expires_at, expires_at, created_at
			FROM iam_sessions WHERE account_id = $1 AND status = 'active'`, se.acct.ID).
			Scan(&r.idleS, &r.lastSeen, &r.idleEnd, &r.expires, &r.createdAt)
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (se stepUpEnv) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := se.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// TestSessionLifetimesFromPolicy: the IAM Session is created with the
// effective Policy's session lifetimes, slides on every entry, and a
// session idle longer than the Tenant's session.idle_timeout must sign in
// again there (docs/06 §4 "Session lifetimes"). Entering the same Client and Tenant again keeps
// one Grant.
func TestSessionLifetimesFromPolicy(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.login.ID, `{"session": {"idle_timeout": "10m", "absolute_lifetime": "1h"}}`)
	b := se.browser(t)
	_, loc := se.enter(t, b, "login", nil)
	if !isCallback(loc) {
		t.Fatalf("first login: %s", loc)
	}
	se.claimsAt(t, b, loc) // the code exchange creates the Grant
	r := se.sessionRow(t)
	if r.idleS != 600 || r.expires.Sub(r.createdAt) < 59*time.Minute || r.expires.Sub(r.createdAt) > 61*time.Minute {
		t.Fatalf("new session: idle %ds, absolute %v; want the Policy's 10m and 1h", r.idleS, r.expires.Sub(r.createdAt))
	}

	// Idle 8 minutes, then entering the Tenant again: no prompt, and the
	// idle window starts over.
	se.exec(t, `UPDATE iam_sessions SET last_seen_at = now() - interval '8 minutes', idle_expires_at = now() + interval '2 minutes' WHERE account_id = $1`, se.acct.ID)
	if _, loc = se.enter(t, b, "login", nil); !isCallback(loc) {
		t.Fatalf("within the idle timeout: %s, want the callback", loc)
	}
	se.claimsAt(t, b, loc)
	if r := se.sessionRow(t); time.Since(r.lastSeen) > time.Minute || time.Until(r.idleEnd) < 9*time.Minute {
		t.Fatalf("after entering: last seen %v, idle ends %v; want now and ~10m", r.lastSeen, r.idleEnd)
	}

	// Idle 11 minutes, while the row is still valid (a looser Tenant
	// could use it): this Tenant asks for the password again.
	se.exec(t, `UPDATE iam_sessions SET last_seen_at = now() - interval '11 minutes', idle_timeout_s = 1800, idle_expires_at = now() + interval '19 minutes' WHERE account_id = $1`, se.acct.ID)
	var id string
	id, loc = se.enter(t, b, "login", nil)
	if !strings.HasSuffix(loc, stepUpURL(id)) {
		t.Fatalf("idle past the Tenant's timeout: %s, want the Step-up page", loc)
	}
	page := b.do(t, "GET", stepUpURL(id), nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, `action="/login/stepup/password"`) {
		t.Fatalf("step-up page = %d, want the re-authentication form:\n%s", page.status, page.body)
	}
	b.post(t, "/login/stepup/password", id, csrfOf(t, page.body), url.Values{"password": {userPassword}})
	if next := b.do(t, "GET", stepUpURL(id), nil, nil); !isCallback(next.header.Get("Location")) {
		t.Fatalf("after re-authenticating: %d %s", next.status, next.header.Get("Location"))
	} else {
		se.claimsAt(t, b, next.header.Get("Location"))
	}
	if r := se.sessionRow(t); time.Since(r.lastSeen) > time.Minute {
		t.Fatalf("after re-authenticating: last seen %v, want now", r.lastSeen)
	}

	// Losing the Redis cache logs nobody out: the next authorize reuses
	// the session from PostgreSQL, without a form.
	keys, err := se.rdb.Keys(context.Background(), redis.SessionKey("*")).Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) > 0 {
		if err := se.rdb.Del(context.Background(), keys...).Err(); err != nil {
			t.Fatal(err)
		}
	}
	reuse := b.start(t, url.Values{"tenant": {"login"}})
	r2 := b.do(t, "GET", "/login?authRequest="+url.QueryEscape(reuse), nil, nil)
	if !isCallback(r2.header.Get("Location")) {
		t.Fatalf("after dropping the cache: %d %s, want the callback", r2.status, r2.header.Get("Location"))
	}
	se.claimsAt(t, b, r2.header.Get("Location"))

	// Entering a Tenant with a looser absolute lifetime grows the session,
	// and the cookie with it.
	se.setPolicy(t, se.login.ID, `{"session": {"idle_timeout": "10m", "absolute_lifetime": "24h"}}`)
	grow := b.start(t, url.Values{"tenant": {"login"}})
	r3 := b.do(t, "GET", "/login?authRequest="+url.QueryEscape(grow), nil, nil)
	if !isCallback(r3.header.Get("Location")) {
		t.Fatalf("looser Policy: %d %s", r3.status, r3.header.Get("Location"))
	}
	se.claimsAt(t, b, r3.header.Get("Location"))
	cookie := cookieNamed(r3.header, session.CookieName)
	row := se.sessionRow(t)
	if cookie == nil || cookie.Expires.Sub(row.expires).Abs() > 2*time.Second || row.expires.Sub(row.createdAt) < 23*time.Hour {
		t.Fatalf("cookie %v, session expires %v (created %v); want the cookie extended to the grown session", cookie, row.expires, row.createdAt)
	}

	// Each Client + Tenant login is one Grant per session, however often;
	// another browser (another IAM Session) gets its own.
	other := se.browser(t)
	_, loc = se.enter(t, other, "login", nil)
	se.claimsAt(t, other, loc)
	var grants, sessions, maxPerSession int
	if err := se.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*), count(DISTINCT session_id), max(n) FROM (
			SELECT session_id, count(*) OVER (PARTITION BY session_id, client_id, tenant_id) AS n
			FROM grants WHERE account_id = $1 AND tenant_id = $2) g`, se.acct.ID, se.login.ID).Scan(&grants, &sessions, &maxPerSession)
	}); err != nil {
		t.Fatal(err)
	}
	if grants != 2 || sessions != 2 || maxPerSession != 1 {
		t.Fatalf("grants for the Login Tenant: %d in %d sessions, at most %d per session; want one per session", grants, sessions, maxPerSession)
	}
}

func cookieNamed(h http.Header, name string) *http.Cookie {
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}
