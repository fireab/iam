package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// grantStates counts the Account's Grants in a Tenant by status/reason.
func (se stepUpEnv) grantStates(t *testing.T, tenantID any) map[string]int {
	t.Helper()
	out := map[string]int{}
	if err := se.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT status::text || coalesce('/' || revoked_reason, ''), count(*)
			FROM grants WHERE account_id = $1 AND tenant_id = $2 GROUP BY 1`, se.acct.ID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			out[k] = n
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (se stepUpEnv) auditCount(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := se.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestSessionLimitEvictOldest (F11): with max_active = 1 and evict_oldest,
// a second device's sign-in revokes the first device's Grants in that
// Tenant, and only there.
func TestSessionLimitEvictOldest(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{}`) // Beta: no rules, to hold a Grant elsewhere
	a := se.browser(t)
	_, loc := se.enter(t, a, "login", nil)
	se.claimsAt(t, a, loc)
	_, loc = se.enter(t, a, "beta", nil)
	se.claimsAt(t, a, loc)

	// The limit arrives after the first device signed in: nothing changes
	// until the next Grant creation.
	se.setPolicy(t, se.login.ID, `{"session": {"max_active": 1, "on_limit": "evict_oldest"}}`)
	if got := se.grantStates(t, se.login.ID); got["active"] != 1 {
		t.Fatalf("after lowering the limit: %v, want the first device's Grant still active", got)
	}
	// The same device entering again holds its Grant already: not new.
	_, loc = se.enter(t, a, "login", nil)
	se.claimsAt(t, a, loc)

	b := se.browser(t)
	_, loc = se.enter(t, b, "login", nil)
	if !isCallback(loc) {
		t.Fatalf("second device: %s, want the callback (evict_oldest needs no page)", loc)
	}
	se.claimsAt(t, b, loc)
	if got := se.grantStates(t, se.login.ID); got["active"] != 1 || got["revoked/session_limit"] != 1 {
		t.Fatalf("Login Grants after the second device: %v, want 1 active and the first revoked for session_limit", got)
	}
	if got := se.grantStates(t, se.beta.ID); got["active"] != 1 {
		t.Fatalf("Beta Grants: %v, want the first device's Beta Grant untouched", got)
	}
	if n := se.auditCount(t, "session.limit_evicted"); n != 1 {
		t.Fatalf("session.limit_evicted audited %d times, want 1", n)
	}
}

// TestSessionLimitDenyNew (F11): with deny_new, the second device stops on
// the "too many active sessions" page, signs the first device out there,
// then signs in. A code obtained before another device took the last place
// cannot be exchanged.
func TestSessionLimitDenyNew(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.login.ID, `{"session": {"max_active": 1, "on_limit": "deny_new"}}`)
	a := se.browser(t)
	_, loc := se.enter(t, a, "login", nil)
	se.claimsAt(t, a, loc)

	b := se.browser(t)
	id, loc := se.enter(t, b, "login", nil)
	if !strings.HasSuffix(loc, stepUpURL(id)) {
		t.Fatalf("second device: %s, want the Step-up page", loc)
	}
	page := b.do(t, "GET", stepUpURL(id), nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, `action="/login/stepup/sign-out"`) {
		t.Fatalf("limit page = %d:\n%s", page.status, page.body)
	}
	target := match(t, sessionFieldRe, page.body)
	if n := strings.Count(page.body, `name="session"`); n != 1 {
		t.Fatalf("devices listed: %d, want the first device only", n)
	}
	// Another device's session ID it does not hold in scope: nothing
	// happens, the page comes back.
	b.post(t, "/login/stepup/sign-out", id, csrfOf(t, page.body), url.Values{"session": {"01937c4e-8b1a-7d2e-9f30-5a6b7c8d9e0f"}})
	if got := se.grantStates(t, se.login.ID); got["active"] != 1 {
		t.Fatalf("after a foreign session ID: %v", got)
	}
	b.post(t, "/login/stepup/sign-out", id, csrfOf(t, page.body), url.Values{"session": {target}})
	next := b.do(t, "GET", stepUpURL(id), nil, nil)
	if !isCallback(next.header.Get("Location")) {
		t.Fatalf("after signing the first device out: %d %s", next.status, next.header.Get("Location"))
	}
	se.claimsAt(t, b, next.header.Get("Location"))
	if got := se.grantStates(t, se.login.ID); got["active"] != 1 || got["revoked/session_limit"] != 1 {
		t.Fatalf("Login Grants: %v, want the second device active and the first revoked", got)
	}
	if n := se.auditCount(t, "session.limit_signed_out"); n != 1 {
		t.Fatalf("session.limit_signed_out audited %d times, want 1", n)
	}

	// Race: a third device gets its code while there is room (the second
	// device's Grant is revoked by hand), then the first device signs in
	// again and takes the place; the third device's code is refused.
	se.exec(t, `UPDATE grants SET status = 'revoked', revoked_reason = 'revoked_by_client' WHERE account_id = $1 AND status = 'active'`, se.acct.ID)
	c := se.browser(t)
	_, cLoc := se.enter(t, c, "login", nil)
	if !isCallback(cLoc) {
		t.Fatalf("third device: %s", cLoc)
	}
	// The first device, signed out by the limit, signs in again: its
	// Grant comes back (and takes the place).
	_, loc = se.enter(t, a, "login", nil)
	if !isCallback(loc) {
		t.Fatalf("first device again: %s", loc)
	}
	se.claimsAt(t, a, loc)
	cb := c.do(t, "GET", cLoc, nil, nil)
	code, _ := url.Parse(cb.header.Get("Location"))
	if tr := c.exchange(t, code.Query().Get("code")); tr.status != http.StatusBadRequest || !strings.Contains(tr.Error, "invalid_grant") {
		t.Fatalf("third device's exchange = %d %s, want invalid_grant", tr.status, tr.Error)
	}
	if n := se.auditCount(t, "session.limit_denied"); n != 1 {
		t.Fatalf("session.limit_denied audited %d times, want 1", n)
	}
}
