package web_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// TestTenantSuspension: a suspended Tenant is closed to its Members and its
// Service Clients at once, and restoring it opens it again (docs/04 F15).
func TestTenantSuspension(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.newAPI(t, true, true)
	b := e.browser(t)
	tr := a.signIn(t, b)
	if n := e.count(t, `SELECT count(*) FROM accounts WHERE id = $1 AND last_login_at > now() - interval '1 minute'`, e.acct.ID); n != 1 {
		t.Error("the sign-in did not record last_login_at")
	}
	backend, api := e.newBackend(t, e.tenantID, nil), e.api(t)
	service := backend.token(t, "users:read")
	admin := uuid.New()
	by := audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin, Reason: "contract ended"}
	change := func(fn func(ctx context.Context, tx pgx.Tx) error) {
		t.Helper()
		if err := e.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error { return fn(t.Context(), tx) }); err != nil {
			t.Fatal(err)
		}
	}
	refresh := func() tokenResponse {
		return b.as(a.id).token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "client_secret": {a.secret}})
	}

	change(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.SuspendTenant(ctx, tx, e.tenantID, time.Now(), by)
		return err
	})
	if a.active(t, tr.AccessToken) {
		t.Error("an access token is still active")
	}
	if got := refresh(); got.status != http.StatusBadRequest || got.Error != "invalid_grant" {
		t.Errorf("refresh = %d %s, want invalid_grant", got.status, got.Error)
	}
	if status, body := callAPI(t, api, "GET", "/api/v1/members", service); status != http.StatusUnauthorized {
		t.Errorf("the Service Client's token still works: %d %s", status, body)
	}
	e.wantRefused(t, "service token", withAssertion(grantForm("users:read"), backend.assertion(t, nil)), http.StatusBadRequest, "unauthorized_client")
	// Someone new cannot sign in either.
	n := e.browser(t).as(a.id)
	id := n.start(t, url.Values{"scope": {"openid"}})
	in := n.submitPassword(t, id, n.toPassword(t, id, userEmail), userEmail, userPassword)
	if loc, err := url.Parse(in.header.Get("Location")); err != nil || loc.Query().Get("error") != "access_denied" {
		t.Errorf("sign-in to a suspended Tenant = %d %s, want access_denied", in.status, loc)
	}

	change(func(ctx context.Context, tx pgx.Tx) error {
		return tenancy.RestoreTenant(ctx, tx, e.tenantID, time.Now(), by)
	})
	if status, body := callAPI(t, api, "GET", "/api/v1/members", service); status != http.StatusOK {
		t.Errorf("the Service Client after the restore: %d %s", status, body)
	}
	if got := refresh(); got.Error != "invalid_grant" {
		t.Errorf("a revoked Grant came back: %+v", got)
	}
	if got := a.signIn(t, e.browser(t)); !a.active(t, got.AccessToken) {
		t.Error("a new sign-in is not active")
	}
	if n := e.count(t, `SELECT count(*) FROM grants WHERE account_id = $1 AND revoked_reason = $2`, e.acct.ID, session.ReasonTenantSuspended); n != 1 {
		t.Errorf("%d Grants revoked by the suspension, want 1", n)
	}
}
