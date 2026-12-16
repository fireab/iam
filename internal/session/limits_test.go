package session_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
)

// TestOnLimitMatchesPolicy: session keeps its own copy of the on_limit
// value (it cannot import policy); they must not drift.
func TestOnLimitMatchesPolicy(t *testing.T) {
	if session.OnLimitEvictOldest != policy.OnLimitEvictOldest {
		t.Fatalf("session.OnLimitEvictOldest = %q, policy says %q", session.OnLimitEvictOldest, policy.OnLimitEvictOldest)
	}
}

// limitEnv is one Tenant with two of its Clients, for an Account.
type limitEnv struct {
	lifetimeEnv
	tenant, appA, appB uuid.UUID
}

func newLimitEnv(t *testing.T) limitEnv {
	t.Helper()
	e := limitEnv{lifetimeEnv: newLifetimeEnv(t), tenant: uuid.New(), appA: uuid.New(), appB: uuid.New()}
	e.exec(t, `INSERT INTO tenants (id, slug, name) VALUES ($1, $2, 'T')`, e.tenant, "t-"+e.tenant.String()[:8])
	e.exec(t, `INSERT INTO tenant_policies (tenant_id) VALUES ($1)`, e.tenant)
	e.exec(t, `INSERT INTO memberships (id, tenant_id, account_id, added_via) VALUES ($1, $2, $3, 'seed')`, uuid.New(), e.tenant, e.account)
	for _, c := range []uuid.UUID{e.appA, e.appB} {
		e.exec(t, `INSERT INTO clients (id, client_id, owner, owner_tenant_id, type, name, token_endpoint_auth)
			VALUES ($1, $2, 'tenant', $3, 'public', 'App', 'none')`, c, "app-"+c.String()[:8], e.tenant)
	}
	return e
}

func (e limitEnv) scope(client uuid.UUID) session.Scope {
	sc := session.Scope{AccountID: e.account, TenantID: e.tenant}
	if client != uuid.Nil {
		sc.ClientID, sc.PerClient = client, true
	}
	return sc
}

func (e limitEnv) authorize(t *testing.T, sess session.Session, client uuid.UUID, limits ...session.Limit) error {
	t.Helper()
	_, err := e.store.Authorize(context.Background(), session.GrantInput{
		SessionID: sess.ID, AccountID: e.account, ClientID: client, ClientRef: "app", TenantID: e.tenant,
		Scopes: []string{"openid"}, Limits: limits,
	}, false)
	return err
}

// grantStatus is the status of a session's Grant for a Client.
func (e limitEnv) grantStatus(t *testing.T, sess session.Session, client uuid.UUID) string {
	t.Helper()
	var st string
	if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT status::text FROM grants WHERE session_id = $1 AND client_id = $2`, sess.ID, client).Scan(&st)
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestSessionLimitScopes (F11): a Client's own limit counts only that
// Client's sessions and evicts only its Grants; the Tenant's limit still
// counts every session in the Tenant when the Client sets its own.
func TestSessionLimitScopes(t *testing.T) {
	e := newLimitEnv(t)
	s1, _ := e.create(t, session.New{})
	s2, _ := e.create(t, session.New{})
	s3, _ := e.create(t, session.New{})
	perA := session.Limit{Max: 1, OnLimit: session.OnLimitEvictOldest, Scope: e.scope(e.appA)}

	// Client A allows one session, B sets no limit; s1 holds Grants for
	// A and B.
	if err := e.authorize(t, s1, e.appA, perA); err != nil {
		t.Fatal(err)
	}
	if err := e.authorize(t, s1, e.appB); err != nil {
		t.Fatal(err)
	}
	if err := e.authorize(t, s2, e.appB); err != nil { // B: not counted for A
		t.Fatal(err)
	}
	if got := e.grantStatus(t, s1, e.appA); got != "active" {
		t.Fatalf("s1 for A after s2 entered B: %s", got)
	}
	if err := e.authorize(t, s3, e.appA, perA); err != nil {
		t.Fatal(err)
	}
	if a, b := e.grantStatus(t, s1, e.appA), e.grantStatus(t, s1, e.appB); a != "revoked" || b != "active" {
		t.Fatalf("s1 after s3 entered A: A %s, B %s; want A revoked, B kept", a, b)
	}

	// The Tenant allows two sessions (deny_new); Client A sets its own
	// limit of two. s2 and s3 fill the Tenant: a session entering A, where
	// only s3 is, is still refused.
	tenant2 := session.Limit{Max: 2, OnLimit: "deny_new", Scope: e.scope(uuid.Nil)}
	perA2 := session.Limit{Max: 2, OnLimit: "deny_new", Scope: e.scope(e.appA)}
	e.exec(t, `UPDATE grants SET status = 'revoked', revoked_reason = 'logout' WHERE session_id = $1`, s1.ID)
	s4, _ := e.create(t, session.New{})
	if err := e.authorize(t, s4, e.appA, tenant2, perA2); !errors.Is(err, session.ErrSessionLimit) {
		t.Fatalf("s4 entering A over the Tenant's limit: %v, want ErrSessionLimit", err)
	}
	// A session already in the Tenant (s2, with B) entering A is not new.
	if err := e.authorize(t, s2, e.appA, tenant2, perA2); err != nil {
		t.Fatalf("s2 entering A: %v", err)
	}
}

// TestRevocationReasonsMatch: identity and mfa keep their own copies of
// the revocation reasons (they reach session through an interface); they
// must not drift.
func TestRevocationReasonsMatch(t *testing.T) {
	for _, c := range []struct{ copy, want string }{
		{identity.ReasonPasswordChanged, session.ReasonPasswordChanged},
		{identity.ReasonAccountDisabled, session.ReasonAccountDisabled},
		{mfa.ReasonMFAReset, session.ReasonMFAReset},
	} {
		if c.copy != c.want {
			t.Errorf("reason %q, session says %q", c.copy, c.want)
		}
	}
}
