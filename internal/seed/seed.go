// Package seed creates the development data of M1: one Tenant and sample
// Clients for local apps and the conformance tests (docs/12-plan.md, M1).
// It is idempotent and refuses to run outside IAM_ENV=dev.
package seed

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/tenancy"
)

// TenantSlug is the seeded Tenant.
const TenantSlug = "dev"

// sampleClients are the seeded Clients, owned by the seeded Tenant.
func sampleClients() []clients.NewClient {
	scopes := []string{"openid", "profile", "email", "offline_access"}
	return []clients.NewClient{
		{
			ClientID: "sample-spa", Name: "Sample SPA", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			Development: true, AllowedScopes: scopes,
			RedirectURIs:           []string{"http://localhost:3000/callback"},
			PostLogoutRedirectURIs: []string{"http://localhost:3000/"},
		},
		{
			ClientID: "sample-web", Name: "Sample web app", Type: clients.TypeConfidential, AuthMethod: clients.AuthClientSecretBasic,
			Development: true, AllowedScopes: scopes,
			RedirectURIs:           []string{"http://localhost:4000/callback"},
			PostLogoutRedirectURIs: []string{"http://localhost:4000/"},
		},
	}
}

// Run creates whatever is missing and reports to out. A new
// client_secret_basic Client's secret is printed once; it cannot be shown
// again.
func Run(ctx context.Context, pool *db.Pool, out io.Writer) error {
	by := audit.Actor{Type: audit.ActorSystem}
	return pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		t, err := tenancy.GetBySlug(ctx, tx, TenantSlug)
		switch {
		case errors.Is(err, tenancy.ErrNotFound):
			if t, err = tenancy.CreateTenant(ctx, tx, TenantSlug, "Dev Tenant", by); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "created tenant %s (%s)\n", t.Slug, t.ID)
		case err != nil:
			return err
		default:
			_, _ = fmt.Fprintf(out, "tenant %s exists (%s)\n", t.Slug, t.ID)
		}
		for _, nc := range sampleClients() {
			nc.OwnerTenantID = &t.ID
			if _, err := clients.Lookup(ctx, tx, nc.ClientID); err == nil {
				_, _ = fmt.Fprintf(out, "client %s exists (secret not shown again)\n", nc.ClientID)
				continue
			} else if !errors.Is(err, clients.ErrNotFound) {
				return err
			}
			c, secret, err := clients.Create(ctx, tx, nc, by)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "created client %s (%s, %s)\n", c.ClientID, c.Type, c.AuthMethod)
			if secret != "" {
				_, _ = fmt.Fprintf(out, "  client_secret: %s  (shown once; store it now)\n", secret)
			}
		}
		return nil
	})
}
