package oidcprovider

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// platformWorld adds to newTestOP's world: Tenant B, a Platform Client
// enabled in A (the test OP's Tenant) and B, and Tenant C where the Member
// also belongs but the Client is not enabled.
type platformWorld struct {
	*testOP
	b, c     tenancy.Tenant
	platform clients.Client
	session  uuid.UUID // a real IAM Session of the Member: Grants need one
}

func newPlatformWorld(t *testing.T) platformWorld {
	t.Helper()
	o := newTestOP(t)
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}
	w := platformWorld{testOP: o}
	err := o.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		if w.b, err = tenancy.CreateTenant(ctx, tx, "beta", "Beta", system); err != nil {
			return err
		}
		if w.c, err = tenancy.CreateTenant(ctx, tx, "gamma", "Gamma", system); err != nil {
			return err
		}
		for _, ten := range []uuid.UUID{w.b.ID, w.c.ID} {
			if _, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
				TenantID: ten, AccountID: o.account, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed,
			}, system); err != nil {
				return err
			}
		}
		if w.platform, _, err = clients.Create(ctx, tx, clients.NewClient{
			ClientID: "platform-" + uuid.NewString()[:8], Name: "Platform app", Type: clients.TypePublic,
			AuthMethod: clients.AuthNone, Development: true, FirstParty: true,
			RedirectURIs: []string{"http://localhost:3000/callback"}, AllowedScopes: []string{"openid", "email"},
		}, system); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO tenant_client_enablements (tenant_id, client_id) VALUES ($1, $3), ($2, $3)`,
			o.tenant.ID, w.b.ID, w.platform.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		sess, _, err := o.storage.sessions.Create(ctx, tx, session.New{
			AccountID: o.account, AuthTime: time.Now(), AMR: []string{"pwd"}, ACR: "urn:iam:acr:pwd",
		})
		w.session = sess.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return w
}

// login starts an authorization request for the Platform Client with the
// extra parameters and completes it as the Member.
func (w platformWorld) login(t *testing.T, extra url.Values) (string, Next) {
	t.Helper()
	status, loc := get(t, w.authorizeURL(func(v url.Values) {
		v.Set("client_id", w.platform.ClientID)
		for k, vs := range extra {
			v[k] = vs
		}
	}))
	if status != http.StatusFound || loc.Path != LoginPath {
		t.Fatalf("authorize = %d %v", status, loc)
	}
	id := loc.Query().Get("authRequest")
	next, err := w.provider.CompleteLogin(context.Background(), id, Login{
		Subject: identity.Subject(w.account), SessionID: w.session, AuthTime: time.Now(), AMR: []string{"pwd"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return id, next
}

// redeem follows the callback to the code and returns the request it
// redeems, with its Active Tenant.
func (w platformWorld) redeem(t *testing.T, next Next) *authRequest {
	t.Helper()
	if next.Step != NextCallback {
		t.Fatalf("next = %+v, want the callback", next)
	}
	_, loc := get(t, next.URL)
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("callback = %v, want a code", loc)
	}
	ar, err := w.storage.AuthRequestByCode(context.Background(), code)
	if err != nil {
		t.Fatal(err)
	}
	return ar.(*authRequest)
}

func clientAnswer(t *testing.T, next Next) url.Values {
	t.Helper()
	if next.Step != NextClient {
		t.Fatalf("next = %+v, want an error to the Client", next)
	}
	u, err := url.Parse(next.URL)
	if err != nil || u.Host != "localhost:3000" || u.Query().Get("state") != "xyz" {
		t.Fatalf("client redirect %q", next.URL)
	}
	return u.Query()
}

func (w platformWorld) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := w.pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// lastAudit returns the newest audit event of an action for the Member.
func (w platformWorld) lastAudit(t *testing.T, action string) (tenantID uuid.NullUUID, details map[string]any) {
	t.Helper()
	err := w.pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT tenant_id, details FROM audit_events
			WHERE action = $1 AND subject_account_id = $2 ORDER BY occurred_at DESC LIMIT 1`, action, w.account).Scan(&tenantID, &details)
	})
	if err != nil {
		t.Fatalf("audit %s: %v", action, err)
	}
	return tenantID, details
}

func TestActiveTenantPlatformClient(t *testing.T) {
	w := newPlatformWorld(t)
	ctx := context.Background()

	// Eligible in A and B, nothing picks one: the chooser.
	if _, next := w.login(t, nil); next.Step != NextChooseTenant {
		t.Fatalf("two eligible tenants: %+v, want the chooser", next)
	}
	// prompt=none cannot show it.
	if q := clientAnswer(t, func() Next { _, n := w.login(t, url.Values{"prompt": {"none"}}); return n }()); q.Get("error") != "interaction_required" {
		t.Fatalf("prompt=none with a choice to make: %v", q)
	}

	// The tenant parameter picks B, by slug or by its tenant_id claim.
	_, next := w.login(t, url.Values{"tenant": {"beta"}})
	ar := w.redeem(t, next)
	if ar.TenantID != w.b.ID {
		t.Fatalf("tenant=beta resolved %v, want B", ar.TenantID)
	}
	if ten, d := w.lastAudit(t, actionTenantResolved); ten.UUID != w.b.ID || d["via"] != "tenant_param" {
		t.Fatalf("audit = %v %v", ten, d)
	}
	_, next = w.login(t, url.Values{"tenant": {"ten_" + w.b.ID.String()}})
	if ar := w.redeem(t, next); ar.TenantID != w.b.ID {
		t.Fatalf("tenant=ten_<B> resolved %v", ar.TenantID)
	}
	// The code exchange; refreshes of this Grant never change the
	// last-used Tenant, only logins do. B is the last one chosen.
	if _, _, err := w.storage.authorize(ctx, ar, false); err != nil {
		t.Fatal(err)
	}
	_, next = w.login(t, nil)
	if ar := w.redeem(t, next); ar.TenantID != w.b.ID {
		t.Fatalf("last used resolved %v, want B", ar.TenantID)
	}
	if _, d := w.lastAudit(t, actionTenantResolved); d["via"] != "last_used" {
		t.Fatalf("audit via = %v, want last_used", d["via"])
	}
	// prompt=select_account asks again.
	if _, next := w.login(t, url.Values{"prompt": {"select_account"}}); next.Step != NextChooseTenant {
		t.Fatalf("select_account: %+v, want the chooser", next)
	}

	// Membership in B suspended: the last-used Tenant is ignored, A is left.
	w.exec(t, `UPDATE memberships SET status = 'suspended' WHERE tenant_id = $1 AND account_id = $2`, w.b.ID, w.account)
	_, next = w.login(t, nil)
	if ar := w.redeem(t, next); ar.TenantID != w.tenant.ID {
		t.Fatalf("after suspension resolved %v, want A", ar.TenantID)
	}
	if _, d := w.lastAudit(t, actionTenantResolved); d["via"] != "only_eligible" {
		t.Fatalf("audit via = %v, want only_eligible", d["via"])
	}

	// Suspended Membership, Client not enabled (C), unknown Tenant: the
	// same answer to the Client.
	var answers []url.Values
	for _, tenant := range []string{"beta", "gamma", "no-such-tenant", uuid.NewString()} {
		_, next := w.login(t, url.Values{"tenant": {tenant}})
		q := clientAnswer(t, next)
		q.Del("state")
		answers = append(answers, q)
	}
	for _, q := range answers {
		if q.Encode() != answers[0].Encode() || q.Get("error") != "access_denied" {
			t.Fatalf("refusals differ or are not access_denied: %v", answers)
		}
	}
	if ten, d := w.lastAudit(t, actionTenantDenied); ten.Valid || d["client_id"] != w.platform.ClientID || d["tenant_param"] != true {
		t.Fatalf("denied audit = %v %v", ten, d)
	}

	// The exchange checks again: suspended between login and code
	// exchange, no Grant.
	_, next = w.login(t, nil) // resolves A
	ar = w.redeem(t, next)
	w.exec(t, `UPDATE memberships SET status = 'suspended' WHERE tenant_id = $1 AND account_id = $2`, w.tenant.ID, w.account)
	if _, _, err := w.storage.authorize(ctx, ar, false); err == nil {
		t.Fatal("grant created after the membership was suspended")
	}
	// No eligible Tenant left at all.
	if q := clientAnswer(t, func() Next { _, n := w.login(t, nil); return n }()); q.Get("error") != "access_denied" {
		t.Fatalf("no eligible tenant: %v", q)
	}
}

func TestActiveTenantTenantClient(t *testing.T) {
	w := newPlatformWorld(t)
	ctx := context.Background()
	start := func(extra url.Values) Next {
		t.Helper()
		_, loc := get(t, w.authorizeURL(func(v url.Values) {
			for k, vs := range extra {
				v[k] = vs
			}
		}))
		next, err := w.provider.CompleteLogin(ctx, loc.Query().Get("authRequest"), Login{
			Subject: identity.Subject(w.account), SessionID: uuid.New(), AuthTime: time.Now(), NewSession: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	// A Tenant Client runs in its owner even with other Memberships and
	// prompt=none (silent SSO needs no UI).
	if ar := w.redeem(t, start(url.Values{"prompt": {"none"}})); ar.TenantID != w.tenant.ID {
		t.Fatalf("tenant client resolved %v, want its owner", ar.TenantID)
	}
	if _, d := w.lastAudit(t, actionTenantResolved); d["via"] != "client_owner" {
		t.Fatalf("audit via = %v", d["via"])
	}
	// A tenant parameter for another Tenant is refused.
	if q := clientAnswer(t, start(url.Values{"tenant": {"beta"}})); q.Get("error") != "access_denied" {
		t.Fatalf("tenant client asked for B: %v", q)
	}
}

func TestMalformedTenantParam(t *testing.T) {
	o := newTestOP(t)
	_, loc := get(t, o.authorizeURL(func(v url.Values) { v.Set("tenant", "Not A Slug!") }))
	if loc == nil || loc.Host != "localhost:3000" || loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("malformed tenant = %v, want invalid_request to the Client", loc)
	}
}

func TestChooserRequestIsNotOfferedAgain(t *testing.T) {
	w := newPlatformWorld(t)
	id, next := w.login(t, nil)
	if next.Step != NextChooseTenant {
		t.Fatalf("next = %+v", next)
	}
	// Authenticated, Tenant pending: the sign-in pages are done with it and
	// the callback issues no code.
	if _, err := w.provider.LoginRequest(context.Background(), id); !errors.Is(err, ErrLoginRequestNotFound) {
		t.Fatalf("login request while choosing = %v", err)
	}
	if _, loc := get(t, w.server.URL+AuthorizePath+"/callback?id="+url.QueryEscape(id)); loc == nil || loc.Query().Get("code") != "" {
		t.Fatalf("callback while choosing = %v, want no code", loc)
	}
}
