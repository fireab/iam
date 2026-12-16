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

// TestSessionLimitEvictOldest (F11): lowering max_active to 1 leaves the
// two running sessions alone; the next new device's sign-in then revokes
// the older sessions' Grants in that Tenant until it fits, and only there.
// A session only in another Tenant is not counted.
func TestSessionLimitEvictOldest(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{}`) // Beta: no rules, to hold Grants elsewhere
	a, b, c := se.browser(t), se.browser(t), se.browser(t)
	for _, step := range []struct {
		b      *browser
		tenant string
	}{{a, "login"}, {a, "beta"}, {b, "login"}, {c, "beta"}} {
		_, loc := se.enter(t, step.b, step.tenant, nil)
		se.claimsAt(t, step.b, loc)
	}

	// The limit arrives after two devices signed in: nothing changes until
	// the next Grant creation, and a device entering again is not new.
	se.setPolicy(t, se.login.ID, `{"session": {"max_active": 1, "on_limit": "evict_oldest"}}`)
	_, loc := se.enter(t, a, "login", nil)
	se.claimsAt(t, a, loc)
	if got := se.grantStates(t, se.login.ID); got["active"] != 2 {
		t.Fatalf("after lowering the limit: %v, want both running sessions' Grants active", got)
	}

	// c holds a Grant in Beta only: entering Login, it is new there.
	_, loc = se.enter(t, c, "login", nil)
	if !isCallback(loc) {
		t.Fatalf("new device: %s, want the callback (evict_oldest needs no page)", loc)
	}
	se.claimsAt(t, c, loc)
	if got := se.grantStates(t, se.login.ID); got["active"] != 1 || got["revoked/session_limit"] != 2 {
		t.Fatalf("Login Grants after the new device: %v, want 1 active and 2 revoked for session_limit", got)
	}
	if got := se.grantStates(t, se.beta.ID); got["active"] != 2 {
		t.Fatalf("Beta Grants: %v, want both untouched", got)
	}
	if n := se.auditCount(t, "session.limit_evicted"); n != 2 {
		t.Fatalf("session.limit_evicted audited %d times, want 2", n)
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
