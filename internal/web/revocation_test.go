package web_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

var offline = url.Values{"scope": {"openid email offline_access"}}

// signedIn is a browser's tokens per Tenant and its IAM Session.
type signedIn struct {
	b   *browser
	rt  map[string]string // Tenant slug -> refresh token
	at  map[string]string // Tenant slug -> access token
	sid uuid.UUID
}

// signIn signs a new browser in to the Client in each Tenant, with
// refresh tokens.
func (se stepUpEnv) signIn(t *testing.T, tenants ...string) signedIn {
	t.Helper()
	s := signedIn{b: se.browser(t), rt: map[string]string{}, at: map[string]string{}}
	for _, slug := range tenants {
		_, loc := se.enter(t, s.b, slug, offline)
		tr := se.tokensAt(t, s.b, loc)
		s.rt[slug], s.at[slug] = tr.RefreshToken, tr.AccessToken
		_, at := se.verify(t, tr.AccessToken)
		s.sid = uuid.MustParse(at["sid"].(string))
	}
	return s
}

// refreshes reports whether the browser's refresh token for the Tenant
// still works; a revoked one must fail with invalid_grant.
func (s signedIn) refreshes(t *testing.T, slug string) bool {
	t.Helper()
	tr := s.b.refresh(t, s.rt[slug])
	switch {
	case tr.status == http.StatusOK:
		s.rt[slug] = tr.RefreshToken
		return true
	case tr.status == http.StatusBadRequest && tr.Error == "invalid_grant":
		return false
	}
	t.Fatalf("refresh in %s = %d %s", slug, tr.status, tr.Error)
	return false
}

func (se stepUpEnv) sessionActive(t *testing.T, id uuid.UUID) bool {
	t.Helper()
	return se.count(t, `SELECT count(*) FROM iam_sessions WHERE id = $1 AND status = 'active'`, id) == 1
}

func (se stepUpEnv) outbox(t *testing.T, typ, reason string) int {
	t.Helper()
	return se.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1 AND ($2 = '' OR payload->>'reason' = $2)`, typ, reason)
}

func (se stepUpEnv) store() *session.Store { return session.NewStore(se.d.Pool, se.rdb) }

var system = audit.Actor{Type: audit.ActorSystem}

func (e *env) revokeIn(tenantID, accountID uuid.UUID, by audit.Actor) (n int, err error) {
	ctx := context.Background()
	err = e.d.Pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		n, err = session.RevokeInTenant(ctx, tx, tenantID, accountID, by)
		return err
	})
	return n, err
}

// TestTenantRevocation (F10): revoking the Account in Tenant Login ends its
// Grants there, refresh tokens included, and leaves its IAM Session and
// its Tenant Beta Grants working. A Platform Admin revocation needs a
// reason, and then ends the IAM Session everywhere.
func TestTenantRevocation(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{}`)
	ctx := context.Background()
	a := se.signIn(t, "login", "beta")

	n, err := se.revokeIn(se.login.ID, se.acct.ID, system)
	if err != nil || n != 1 {
		t.Fatalf("RevokeInTenant = %d, %v; want 1 Grant", n, err)
	}
	for slug, want := range map[string]int{"login": http.StatusUnauthorized, "beta": http.StatusOK} {
		if status, _, _ := a.b.userinfo(t, http.MethodGet, a.at[slug]); status != want {
			t.Errorf("userinfo in %s = %d, want %d", slug, status, want)
		}
	}
	if a.refreshes(t, "login") {
		t.Fatal("the revoked Tenant's refresh token still works")
	}
	if !a.refreshes(t, "beta") || !se.sessionActive(t, a.sid) {
		t.Fatal("the other Tenant's Grant or the IAM Session was touched")
	}
	if se.outbox(t, "grant.revoked", session.ReasonRevokedByAdmin) != 1 || se.auditCount(t, "grants.revoked") != 1 ||
		se.outbox(t, session.EventBackchannelLogout, session.ReasonRevokedByAdmin) != 1 {
		t.Fatal("grant.revoked not published or grants.revoked not audited")
	}
	// Entering Login again needs the password (Step-up rule 1), then the
	// Grant is renewed.
	id, loc := se.enter(t, a.b, "login", offline)
	page := a.b.do(t, "GET", stepUpURL(id), nil, nil)
	if !strings.HasSuffix(loc, stepUpURL(id)) || !strings.Contains(page.body, `action="/login/stepup/password"`) {
		t.Fatalf("re-entering the revoked Tenant = %s:\n%s", loc, page.body)
	}
	if r := a.b.post(t, "/login/stepup/password", id, csrfOf(t, page.body), url.Values{"password": {userPassword}}); r.status != http.StatusSeeOther {
		t.Fatalf("re-authentication = %d", r.status)
	}
	loc = a.b.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location")
	if !isCallback(loc) {
		t.Fatalf("after re-authenticating: %s", loc)
	}
	a.rt["login"] = se.tokensAt(t, a.b, loc).RefreshToken
	if !a.refreshes(t, "login") {
		t.Fatal("the renewed Grant does not refresh")
	}

	// Platform Admin: a reason is required.
	admin := uuid.New()
	noReason := audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin}
	if err := se.store().RevokeSession(ctx, a.sid, noReason); !errors.Is(err, session.ErrReasonRequired) {
		t.Fatalf("RevokeSession without a reason = %v", err)
	}
	if _, err := se.revokeIn(se.login.ID, se.acct.ID, noReason); !errors.Is(err, session.ErrReasonRequired) {
		t.Fatalf("RevokeInTenant by a Platform Admin without a reason = %v", err)
	}
	withReason := noReason
	withReason.Reason = "ticket 4711: stolen laptop"
	if _, err := se.revokeIn(se.beta.ID, se.acct.ID, withReason); err != nil {
		t.Fatal(err)
	}
	if a.refreshes(t, "beta") || se.outbox(t, "account.security_notice", withReason.Reason) != 1 {
		t.Fatal("a Platform Admin's Tenant revocation did not revoke or notify")
	}
	if err := se.store().RevokeSession(ctx, a.sid, withReason); err != nil {
		t.Fatal(err)
	}
	if se.sessionActive(t, a.sid) || a.refreshes(t, "login") {
		t.Fatal("the IAM Session or a Grant survived the Platform Admin revocation")
	}
	if se.outbox(t, "account.security_notice", withReason.Reason) != 2 || se.outbox(t, "session.revoked", session.ReasonRevokedByAdmin) != 1 {
		t.Fatal("the Account was not notified or session.revoked not published")
	}
	if err := se.store().RevokeSession(ctx, uuid.New(), withReason); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("unknown session = %v", err)
	}
}

// TestRevocationTriggers (F10): each automatic trigger revokes what it
// must, in the same transaction as its outbox events.
func TestRevocationTriggers(t *testing.T) {
	ctx := context.Background()
	// Two devices: a in Login and Beta, b in Login.
	setup := func(t *testing.T) (stepUpEnv, signedIn, signedIn) {
		se := newStepUpEnv(t)
		se.setPolicy(t, se.beta.ID, `{}`)
		return se, se.signIn(t, "login", "beta"), se.signIn(t, "login")
	}
	inLogin := func(se stepUpEnv, fn func(tx pgx.Tx) error) error { return se.d.Pool.InTenantTx(ctx, se.login.ID, fn) }

	for _, tc := range []struct {
		name, event string
		trigger     func(se stepUpEnv) error
	}{
		{"membership suspended", "membership.suspended", func(se stepUpEnv) error {
			return inLogin(se, func(tx pgx.Tx) error {
				_, err := tenancy.SuspendMember(ctx, tx, se.login.ID, se.acct.ID, system)
				return err
			})
		}},
		{"membership removed", "membership.removed", func(se stepUpEnv) error {
			return inLogin(se, func(tx pgx.Tx) error {
				_, err := tenancy.RemoveMember(ctx, tx, se.login.ID, se.acct.ID, system)
				return err
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			se, a, b := setup(t)
			if err := tc.trigger(se); err != nil {
				t.Fatal(err)
			}
			if a.refreshes(t, "login") || b.refreshes(t, "login") {
				t.Fatal("a Login Grant survived")
			}
			if !a.refreshes(t, "beta") || !se.sessionActive(t, a.sid) || !se.sessionActive(t, b.sid) {
				t.Fatal("the Beta Grant or an IAM Session was touched")
			}
			reason := strings.ReplaceAll(tc.event, ".", "_")
			if se.outbox(t, tc.event, "") != 1 || se.outbox(t, "grant.revoked", reason) != 2 || se.outbox(t, session.EventBackchannelLogout, reason) != 2 {
				t.Fatalf("%s or grant.revoked not published", tc.event)
			}
		})
	}

	t.Run("client disabled", func(t *testing.T) {
		se, a, b := setup(t)
		enable := func(on bool) {
			t.Helper()
			if err := inLogin(se, func(tx pgx.Tx) error {
				c, err := clients.Lookup(ctx, tx, se.clientID)
				if err != nil {
					return err
				}
				return clients.SetEnablement(ctx, tx, se.login.ID, c, on, system)
			}); err != nil {
				t.Fatal(err)
			}
		}
		enable(false)
		if a.refreshes(t, "login") || b.refreshes(t, "login") {
			t.Fatal("a Login Grant survived disabling the Client")
		}
		if !a.refreshes(t, "beta") || !se.sessionActive(t, a.sid) {
			t.Fatal("the Beta Grant or the IAM Session was touched")
		}
		if se.outbox(t, "grant.revoked", session.ReasonClientDisabled) != 2 || se.outbox(t, session.EventBackchannelLogout, session.ReasonClientDisabled) != 2 {
			t.Fatal("grant.revoked not published")
		}
		// Enabled again: the session comes back only by authenticating.
		enable(true)
		id, loc := se.enter(t, a.b, "login", offline)
		page := a.b.do(t, "GET", stepUpURL(id), nil, nil)
		if !strings.HasSuffix(loc, stepUpURL(id)) || !strings.Contains(page.body, `action="/login/stepup/password"`) {
			t.Fatalf("re-entering after the Client came back = %s", loc)
		}
	})

	t.Run("account disabled", func(t *testing.T) {
		se, a, b := setup(t)
		if err := se.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			_, err := identity.DisableAccount(ctx, tx, se.acct.ID, "fraud", se.store(), system)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if se.sessionActive(t, a.sid) || se.sessionActive(t, b.sid) || a.refreshes(t, "login") || a.refreshes(t, "beta") || b.refreshes(t, "login") {
			t.Fatal("something survived disabling the Account")
		}
		if se.outbox(t, "session.revoked", session.ReasonAccountDisabled) != 2 || se.outbox(t, "grant.revoked", session.ReasonSessionEnded) != 3 ||
			se.outbox(t, session.EventBackchannelLogout, session.ReasonAccountDisabled) != 3 {
			t.Fatal("session.revoked or grant.revoked not published")
		}
		if err := se.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			_, err := identity.DisableAccount(ctx, tx, se.acct.ID, "again", se.store(), system)
			return err
		}); !errors.Is(err, identity.ErrAlreadyDisabled) {
			t.Fatalf("disabling twice = %v", err)
		}
	})

	t.Run("mfa reset", func(t *testing.T) {
		se, a, b := setup(t)
		svc := mfa.NewService(se.d.Pool, nil, nil, "Central IAM", se.store())
		if err := svc.Reset(ctx, se.acct.ID, b.sid, system); err != nil {
			t.Fatal(err)
		}
		if se.sessionActive(t, a.sid) || a.refreshes(t, "beta") {
			t.Fatal("the other session survived the MFA reset")
		}
		if !se.sessionActive(t, b.sid) || !b.refreshes(t, "login") {
			t.Fatal("the session making the reset was ended")
		}
		if se.outbox(t, "session.revoked", session.ReasonMFAReset) != 1 || se.auditCount(t, "mfa.reset") != 1 {
			t.Fatal("session.revoked not published or mfa.reset not audited")
		}
	})

	t.Run("password change", func(t *testing.T) {
		se, a, _ := setup(t)
		// Login's Policy now wants a longer password: a new device must
		// change it (Step-up rule 6), which ends the Account's other
		// sessions.
		se.setPolicy(t, se.login.ID, `{"password": {"min_length": 20}}`)
		changedBefore := se.outbox(t, "credential.changed", "")
		c := se.browser(t)
		id, _ := se.enter(t, c, "login", offline)
		page := c.do(t, "GET", stepUpURL(id), nil, nil)
		next := "a new and much longer passphrase"
		r := c.post(t, "/login/stepup/new-password", id, csrfOf(t, page.body),
			url.Values{"current_password": {userPassword}, "new_password": {next}, "confirm_password": {next}})
		if r.status != http.StatusSeeOther {
			t.Fatalf("change password = %d:\n%s", r.status, r.body)
		}
		if se.sessionActive(t, a.sid) || a.refreshes(t, "login") || a.refreshes(t, "beta") {
			t.Fatal("another session survived the password change")
		}
		loc := c.do(t, "GET", stepUpURL(id), nil, nil).header.Get("Location")
		if !isCallback(loc) {
			t.Fatalf("the changing device cannot continue: %s", loc)
		}
		se.tokensAt(t, c, loc)
		if se.outbox(t, "session.revoked", session.ReasonPasswordChanged) != 2 || se.outbox(t, "credential.changed", "") != changedBefore+1 {
			t.Fatal("session.revoked or credential.changed not published")
		}
	})
}
