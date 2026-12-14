package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/policy"
)

// TestPolicyAppliesAtNextTokenRequest: token lifetimes come from the
// effective policy of the token's Tenant and Client, and a policy change
// applies at the next refresh without ending the session (docs/06 §5).
func TestPolicyAppliesAtNextTokenRequest(t *testing.T) {
	ce := newChooserEnv(t)
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}
	inBeta := func(fn func(tx pgx.Tx) error) {
		t.Helper()
		if err := ce.d.Pool.InTenantTx(ctx, ce.beta.ID, fn); err != nil {
			t.Fatal(err)
		}
	}
	setTenant := func(doc string) {
		t.Helper()
		p, err := policy.Decode([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		inBeta(func(tx pgx.Tx) error { _, err := policy.SetTenant(ctx, tx, system, ce.beta.ID, p); return err })
	}
	lifetime := func(tr tokenResponse) time.Duration {
		t.Helper()
		_, at := ce.verify(t, tr.AccessToken)
		return time.Duration(at["exp"].(float64)-at["iat"].(float64)) * time.Second
	}

	setTenant(`{"tokens": {"access_token_ttl": "12m"}}`)
	b := ce.browser(t)
	_, done := b.passwordLogin(t, url.Values{"tenant": {"beta"}, "scope": {"openid offline_access"}})
	if done.status != http.StatusSeeOther || !strings.Contains(done.header.Get("Location"), "/oauth/authorize/callback") {
		t.Fatalf("login = %d %s", done.status, done.header.Get("Location"))
	}
	first := ce.tokensAt(t, b, done.header.Get("Location"))
	if got := lifetime(first); got != 12*time.Minute || first.ExpiresIn > 720 || first.ExpiresIn < 715 {
		t.Fatalf("access token lifetime = %s (expires_in %d), want the Tenant's 12m", got, first.ExpiresIn)
	}

	// The Client's policy for Beta tightens the lifetimes; the session and
	// its refresh token stay valid, and the next refresh uses the new ones.
	p, err := policy.Decode([]byte(`{"tokens": {"access_token_ttl": "5m", "refresh_token_idle": "2h"}}`))
	if err != nil {
		t.Fatal(err)
	}
	beta := ce.beta.ID
	inBeta(func(tx pgx.Tx) error { _, err := policy.SetClient(ctx, tx, system, ce.clientID, &beta, p); return err })
	next := b.refresh(t, first.RefreshToken)
	if next.status != http.StatusOK {
		t.Fatalf("refresh after the policy change = %d %s", next.status, next.Error)
	}
	if got := lifetime(next); got != 5*time.Minute {
		t.Fatalf("access token lifetime after the change = %s, want 5m", got)
	}
	var secs int64
	inBeta(func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT extract(epoch FROM idle_expires_at - created_at)::bigint
			FROM refresh_tokens WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1`, beta).Scan(&secs)
	})
	idle := time.Duration(secs) * time.Second
	if idle < 2*time.Hour-time.Minute || idle > 2*time.Hour+time.Minute {
		t.Fatalf("new refresh token idle window = %s, want the policy's 2h", idle)
	}
}
