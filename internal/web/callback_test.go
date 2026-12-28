package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/web"
)

// TestCallbackOnlyForTheBrowserThatSignedIn: someone starts a login, has
// another person finish it, and asks the callback for the code. They hold
// the request ID and the PKCE verifier, so the code would be the account.
func TestCallbackOnlyForTheBrowserThatSignedIn(t *testing.T) {
	e := newEnv(t, fastArgon2)
	refused := func(what string, b *browser, id string) {
		t.Helper()
		r := b.do(t, "GET", "/oauth/authorize/callback?id="+url.QueryEscape(id), nil, nil)
		if r.status != http.StatusBadRequest || r.header.Get("Location") != "" {
			t.Fatalf("%s: callback = %d %s, want 400 and no redirect", what, r.status, r.header.Get("Location"))
		}
	}
	attacker, victim := e.browser(t), e.browser(t)
	id := attacker.start(t, nil)
	refused("before the login", attacker, id)
	signedIn := e.browser(t)
	signedIn.code(t, "openid email")
	refused("another session, before the login", signedIn, id)

	// The other person signs in with the link.
	done := victim.submitPassword(t, id, victim.toPassword(t, id, userEmail), userEmail, userPassword)
	callback := done.header.Get("Location")
	wantCallback(t, "after the password", callback)
	refused("no session", attacker, id)

	// The id may also come in a form body.
	if r := attacker.do(t, "POST", "/oauth/authorize/callback", url.Values{"id": {id}}, nil); r.status != http.StatusBadRequest {
		t.Fatalf("posted id = %d %s", r.status, r.header.Get("Location"))
	}

	// No other spelling of the path reaches the library unchecked.
	for _, p := range []string{
		"/oauth/authorize/callback/", "/oauth/authorize//callback", "/oauth/authorize%2Fcallback",
		"/oauth/authorize/call%62ack", "/oauth/./authorize/callback", "/oauth/x/../authorize/callback",
	} {
		if r := attacker.do(t, "GET", p+"?id="+url.QueryEscape(id), nil, nil); strings.Contains(r.header.Get("Location"), "code=") {
			t.Fatalf("%s gave a code", p)
		}
	}

	// Another IAM Session, even of the same Account, is another browser.
	refused("another session", signedIn, id)

	// The right browser still gets its code, once.
	if tr := victim.exchange(t, victim.codeAt(t, callback)); tr.status != http.StatusOK {
		t.Fatalf("the browser that signed in: %+v", tr)
	}
	if again := victim.do(t, "GET", callback, nil, nil).header.Get("Location"); strings.Contains(again, "code=") {
		t.Fatalf("second code: %s", again)
	}

	// A session that ended collects nothing.
	id = victim.start(t, nil)
	if r := victim.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil); r.status != http.StatusSeeOther {
		t.Fatalf("session reuse = %d", r.status)
	}
	if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := session.NewStore(e.d.Pool, e.rdb).EndAccountSessions(context.Background(), tx, e.acct.ID, uuid.Nil, session.ReasonPasswordChanged, system)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	refused("ended session", victim, id)
}
